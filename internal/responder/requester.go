package responder

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/go-logr/logr"

	"github.com/yuanying/vuln-tracker/internal/github"
	"github.com/yuanying/vuln-tracker/internal/state"
)

const (
	// BackoffBase is the wait after the first failure; it doubles with
	// every failure after it, up to the requester's MaxBackoff (ADR 0017).
	BackoffBase = 10 * time.Minute
	// DefaultMaxBackoff is the longest wait between failures when
	// MaxBackoff is not set.
	DefaultMaxBackoff = 24 * time.Hour
	// summaryRunes bounds the summary kept for the digest.
	summaryRunes = 200
)

// Requester asks vuln-responder about one target at a time (ADR 0009). What
// to ask, and when, is decided by the caller from the findings and the
// records (ADR 0017); the requester sends, follows the task and records how
// it ended.
type Requester struct {
	Client A2A
	// Mode is the data part's mode: "vex-only" or "fix".
	Mode string
	// DashboardURL is handed along in every request.
	DashboardURL string
	// TaskTimeout is how long a task is waited for.
	TaskTimeout time.Duration
	// MaxBackoff bounds the wait after a failure. Zero is
	// DefaultMaxBackoff.
	MaxBackoff time.Duration
	Log        logr.Logger
}

// terminal says whether a state is final, and whether vuln-responder
// answered: an answer is read for its result block, anything else is a
// failure.
func terminal(st string) (final, answered bool) {
	switch st {
	case "completed", "canceled":
		return true, true
	case "failed", "rejected", "error", "timeout":
		return true, false
	}
	return false, false
}

// Running says whether a request still waits for its task.
func Running(r state.Request) bool {
	if r.TaskID == "" || r.State == "" {
		return false
	}
	final, _ := terminal(r.State)
	return !final
}

// Busy returns the key of the request that still runs, if any: only one runs
// at a time.
func Busy(records map[string]state.Request) (string, bool) {
	keys := make([]string, 0, len(records))
	for k := range records {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if Running(records[k]) {
			return k, true
		}
	}
	return "", false
}

// States the tracker gives a request of its own, besides "error" and
// "timeout" (ADR 0017).
const (
	// StateSending: the attempt was saved and is being sent. Found after a
	// restart, it may or may not have been delivered.
	StateSending = "sending"
	// StateUnsure: sending failed in a way that may have delivered it.
	StateUnsure = "unsure"
)

// UnsureWait is how long a request that may have been delivered is given
// before the target is looked at again: vuln-responder's time limit for one
// task (taskTimeLimit, 60 minutes). After it, the branch is looked at before
// asking again (ADR 0017).
const UnsureWait = 60 * time.Minute

// Send prepares and delivers a request in one go.
func (r *Requester) Send(ctx context.Context, now time.Time, w Wanted, records map[string]state.Request) {
	r.Prepare(now, w, records)
	r.Deliver(ctx, now, w, records)
}

// Prepare records a new attempt for w without sending it: its ID, the
// findings, the branch and the time. The caller saves the records before
// Deliver, so that a restart knows the attempt may have gone out and does
// not send it again at once (ADR 0017).
func (r *Requester) Prepare(now time.Time, w Wanted, records map[string]state.Request) {
	k := w.Target.Key()
	rec := records[k]
	rec.TargetType, rec.Target, rec.Branch = w.Target.Type, w.Target.Name(), w.Branch
	rec.Sending = nil
	for _, f := range w.Findings {
		if !slices.Contains(rec.Sending, f.Key()) {
			rec.Sending = append(rec.Sending, f.Key())
		}
	}
	sort.Strings(rec.Sending)
	// What the records of v0.5 and before remembered as asked is now
	// replaced by what was sent (ADR 0017).
	rec.Asked = nil
	rec.PR, rec.Summary, rec.TaskID = "", "", ""
	rec.Outcome, rec.Turn, rec.Reason, rec.RenovateBranch, rec.RepliedAt = "", "", "", "", 0
	rec.AttemptID, rec.State = messageID(), StateSending
	rec.SentAt, rec.UpdatedAt = now.Unix(), now.Unix()
	rec.NextAttempt = now.Add(UnsureWait).Unix()
	records[k] = rec
}

// Deliver sends the attempt Prepare recorded and records how it went.
func (r *Requester) Deliver(ctx context.Context, now time.Time, w Wanted, records map[string]state.Request) {
	k := w.Target.Key()
	rec := records[k]
	text, data := Build(w, r.Mode, r.DashboardURL)
	task, err := r.Client.Send(ctx, Message{MessageID: rec.AttemptID, ContextID: rec.ContextID, Text: text, Data: data})
	var rpcErr *RPCError
	if err != nil && rec.ContextID != "" && errors.As(err, &rpcErr) {
		// vuln-responder numbers contexts and forgets unused ones; start
		// a new one. The first message was refused, so this is the same
		// attempt.
		r.Log.Info("vuln-responder refused the target's context; starting a new one", "target", k, "contextId", rec.ContextID, "error", err.Error())
		task, err = r.Client.Send(ctx, Message{MessageID: rec.AttemptID + "-1", Text: text, Data: data})
	}
	var unsure *UncertainError
	switch {
	case errors.As(err, &unsure):
		r.Log.Error(err, "asking vuln-responder; it may have been delivered, so the target waits before it is looked at again", "target", k, "attempt", rec.AttemptID)
		rec.Reason = Summary([]string{err.Error()})
		rec = r.fail(rec, now, StateUnsure)
		rec.NextAttempt = max(rec.NextAttempt, now.Add(UnsureWait).Unix())
		records[k] = rec
		return
	case err != nil:
		r.Log.Error(err, "asking vuln-responder", "target", k)
		rec.Reason = Summary([]string{err.Error()})
		records[k] = r.fail(rec, now, "error")
		return
	}
	r.Log.Info("asked vuln-responder", "target", k, "task", task.ID, "contextId", task.ContextID, "branch", w.Branch, "attempt", rec.AttemptID, "findings", len(rec.Sending))
	rec.TaskID, rec.ContextID, rec.State, rec.NextAttempt = task.ID, task.ContextID, task.State, 0
	records[k] = r.settle(rec, now, task)
}

// Poll looks at the running request of key and reports whether its record
// changed.
func (r *Requester) Poll(ctx context.Context, now time.Time, k string, records map[string]state.Request) bool {
	rec := records[k]
	if r.TaskTimeout > 0 && now.Sub(time.Unix(rec.SentAt, 0)) > r.TaskTimeout {
		r.Log.Info("gave up waiting for vuln-responder", "target", k, "task", rec.TaskID)
		rec.Reason = "the task did not end in time"
		records[k] = r.fail(rec, now, "timeout")
		return true
	}
	task, err := r.Client.Get(ctx, rec.TaskID)
	if err != nil {
		var rpcErr *RPCError
		if !errors.As(err, &rpcErr) {
			// The network; look again next time.
			r.Log.Error(err, "looking at a vuln-responder task", "target", k, "task", rec.TaskID)
			return false
		}
		r.Log.Error(err, "vuln-responder no longer knows the task", "target", k, "task", rec.TaskID)
		rec.Reason = Summary([]string{err.Error()})
		records[k] = r.fail(rec, now, "error")
		return true
	}
	if task.State == rec.State {
		return false
	}
	rec.State, rec.UpdatedAt = task.State, now.Unix()
	records[k] = r.settle(rec, now, task)
	return true
}

// settle records a task that has ended: the result block of an answer, or a
// failure.
func (r *Requester) settle(rec state.Request, now time.Time, task Task) state.Request {
	final, answered := terminal(task.State)
	if !final {
		return rec
	}
	target := rec.TargetType + ":" + rec.Target
	rec.Summary, rec.UpdatedAt = Summary(task.Texts), now.Unix()
	if !answered {
		r.Log.Info("vuln-responder did not finish", "target", target, "state", task.State, "reply", rec.Summary)
		rec.Reason = rec.Summary
		return r.fail(rec, now, task.State)
	}
	res, err := ParseResult(task.Texts)
	if err != nil {
		r.Log.Info("vuln-responder's reply cannot be read; trying again later", "target", target, "state", task.State, "error", err.Error(), "reply", rec.Summary)
		rec.Outcome, rec.Reason = OutcomeFailed, err.Error()
		return r.fail(rec, now, task.State)
	}
	rec.Outcome, rec.Turn, rec.Reason, rec.RenovateBranch = res.Outcome, res.Turn, res.Reason, res.RenovateBranch
	rec.PR, rec.RepliedAt = res.PR, now.Unix()
	r.Log.Info("vuln-responder answered", "target", target, "state", task.State, "outcome", res.Outcome, "turn", res.Turn, "pr", res.PR, "reason", res.Reason)
	if res.Outcome == OutcomeFailed {
		return r.fail(rec, now, task.State)
	}
	rec.Attempts, rec.NextAttempt = 0, 0
	return rec
}

// fail records a failure and when to try again. There is no last attempt:
// the wait doubles from BackoffBase up to MaxBackoff (ADR 0017).
func (r *Requester) fail(rec state.Request, now time.Time, st string) state.Request {
	rec.State, rec.UpdatedAt = st, now.Unix()
	rec.Attempts++
	rec.NextAttempt = now.Add(r.Backoff(rec.Attempts)).Unix()
	return rec
}

// Backoff is the wait after the given number of failures in a row: from
// BackoffBase, doubling, up to MaxBackoff.
func (r *Requester) Backoff(attempts int) time.Duration {
	limit := r.MaxBackoff
	if limit <= 0 {
		limit = DefaultMaxBackoff
	}
	d := BackoffBase
	for i := 1; i < attempts && d < limit; i++ {
		d *= 2
	}
	return min(d, limit)
}

var pullRequestRE = regexp.MustCompile(`https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/[0-9]+`)

// PullRequestURL is the first GitHub pull request named in the reply. A URL
// is taken only if github.ParsePullRequestURL reads it, the same check the
// tracker reads the pull request with, so a number below 1 is not one.
func PullRequestURL(texts []string) string {
	for _, t := range texts {
		for _, u := range pullRequestRE.FindAllString(t, -1) {
			if _, _, ok := github.ParsePullRequestURL(u); ok {
				return u
			}
		}
	}
	return ""
}

// Summary is the first line of the reply that is not blank.
func Summary(texts []string) string {
	for _, t := range texts {
		for _, line := range strings.Split(t, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if r := []rune(line); len(r) > summaryRunes {
				line = string(r[:summaryRunes]) + "…"
			}
			return line
		}
	}
	return ""
}
