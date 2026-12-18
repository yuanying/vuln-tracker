package responder

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ResultHeader opens the block vuln-responder ends every reply with (契約 H,
// ADR 0017).
const ResultHeader = "vuln-triage-result/v1"

// Outcomes of a reply (ADR 0017).
const (
	// OutcomePR: a pull request was opened or updated.
	OutcomePR = "pr"
	// OutcomeRenovateKicked: Renovate was asked to open its pull request on
	// RenovateBranch.
	OutcomeRenovateKicked = "renovate-kicked"
	// OutcomeWaiting: nothing to do now; Turn says who is to move.
	OutcomeWaiting = "waiting"
	// OutcomeNotNeeded: no fix is needed, and no pull request says so.
	OutcomeNotNeeded = "not-needed"
	// OutcomeFailed: vuln-responder could not do it. A reply without a
	// readable block is recorded as this too.
	OutcomeFailed = "failed"
)

var outcomes = []string{OutcomePR, OutcomeRenovateKicked, OutcomeWaiting, OutcomeNotNeeded, OutcomeFailed}

// Turns a reply may name. The tracker adds "unknown" and "none" of its own.
var replyTurns = []string{"user", "upstream", "automation", "responder"}

// Result is the block at the end of a reply.
type Result struct {
	Outcome        string
	Turn           string
	PR             string
	RenovateBranch string
	Reason         string
}

// ParseResult reads the last result block among the reply's texts. A reply
// without one, or with an outcome it does not know, is an error: the tracker
// treats it as a failure (ADR 0017). Unknown keys are ignored, and so is a
// turn it does not know.
func ParseResult(texts []string) (Result, error) {
	var lines []string
	found := false
	for _, t := range texts {
		ls := strings.Split(t, "\n")
		for i, l := range ls {
			if strings.TrimSpace(l) == ResultHeader {
				lines, found = ls[i+1:], true
			}
		}
	}
	if !found {
		return Result{}, errors.New("the reply has no " + ResultHeader + " block")
	}
	var r Result
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			break
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			break
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "outcome":
			r.Outcome = v
		case "turn":
			r.Turn = v
		case "pr":
			r.PR = PullRequestURL([]string{v})
		case "renovate-branch":
			r.RenovateBranch = v
		case "reason":
			r.Reason = v
		}
	}
	if !slices.Contains(outcomes, r.Outcome) {
		return Result{}, fmt.Errorf("the reply's outcome %q is not one of %s", r.Outcome, strings.Join(outcomes, ", "))
	}
	if !slices.Contains(replyTurns, r.Turn) {
		r.Turn = ""
	}
	if r.Outcome == OutcomePR && r.PR == "" {
		// The block says a pull request was opened; take it from the
		// text if the block left it out.
		if r.PR = PullRequestURL(texts); r.PR == "" {
			return Result{}, errors.New("the reply's outcome is pr, but it names no pull request")
		}
	}
	if r.Outcome == OutcomeRenovateKicked && r.RenovateBranch == "" {
		return Result{}, errors.New("the reply's outcome is renovate-kicked, but it names no renovate-branch")
	}
	return r, nil
}
