package responder

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"

	"github.com/yuanying/vuln-tracker/internal/state"
)

var t0 = time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)

// fakeA2A is vuln-responder as the requester sees it: tasks it numbers itself,
// whose states the test moves along.
type fakeA2A struct {
	sent     []Message
	gets     []string
	tasks    map[string]*Task
	contexts map[string]bool
	sendErr  error
	getErr   error
	n        int
}

func newFake() *fakeA2A {
	return &fakeA2A{tasks: map[string]*Task{}, contexts: map[string]bool{}}
}

func (f *fakeA2A) Send(_ context.Context, m Message) (Task, error) {
	f.sent = append(f.sent, m)
	if f.sendErr != nil {
		return Task{}, f.sendErr
	}
	if m.ContextID != "" && !f.contexts[m.ContextID] {
		return Task{}, &RPCError{Code: -32602, Message: "Unknown contextId"}
	}
	f.n++
	ctxID := m.ContextID
	if ctxID == "" {
		ctxID = fmt.Sprintf("ctx-%d", f.n)
		f.contexts[ctxID] = true
	}
	task := &Task{ID: fmt.Sprintf("task-%d", f.n), ContextID: ctxID, State: "submitted"}
	f.tasks[task.ID] = task
	return *task, nil
}

func (f *fakeA2A) Get(_ context.Context, id string) (Task, error) {
	f.gets = append(f.gets, id)
	if f.getErr != nil {
		return Task{}, f.getErr
	}
	task, ok := f.tasks[id]
	if !ok {
		return Task{}, &RPCError{Code: -32001, Message: "Task not found"}
	}
	return *task, nil
}

func (f *fakeA2A) finish(id, state string, texts ...string) {
	f.tasks[id].State = state
	f.tasks[id].Texts = texts
}

func finding(image, id, pkg, digest string) Finding {
	return Finding{
		VulnerabilityID: id, Severity: "CRITICAL", Package: pkg, InstalledVersion: "1.0", FixedVersion: "1.1",
		Stage: "unfixed", VexState: "none", Image: image, Tag: "v1", Digest: digest, Trigger: TriggerTriage,
		Workloads: []Workload{{Namespace: "ns", Kind: "ReplicaSet", Name: "app-1", Container: "app"}},
	}
}

// bumped is a finding whose stage reached a fixed version (ADR 0011).
func bumped(f Finding, st, tag, digest string, renovate ...string) Finding {
	f.Trigger, f.Stage, f.FixedInTag, f.FixedInDigest, f.RenovatePRs = TriggerBump, st, tag, digest, renovate
	return f
}

const hshelfImage = "ghcr.io/yuanying/hshelf"

func hshelfWanted(findings ...Finding) Wanted {
	return Wanted{Target: Target{Type: "source", Repository: "yuanying/hshelf"}, Findings: findings}
}

func longhornWanted(findings ...Finding) Wanted {
	return Wanted{Target: Target{Type: "image", Image: "index.docker.io/longhornio/longhorn-engine"}, Findings: findings}
}

func newRequester(f *fakeA2A) *Requester {
	return &Requester{Client: f, Mode: "vex-only", DashboardURL: "https://grafana.example/d/vuln", TaskTimeout: 3 * time.Hour, Log: logr.Discard()}
}

// reply is a reply that ends with the result block (契約 H).
func reply(summary string, block ...string) string {
	return summary + "\n\n" + ResultHeader + "\n" + strings.Join(block, "\n")
}

// One request runs at a time; its task is followed until it ends, and the
// result block of the reply is recorded (ADR 0017).
func TestSendPollAndRecordTheResult(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := newRequester(f)
	recs := map[string]state.Request{}
	const key = "source:yuanying/hshelf"
	w := hshelfWanted(finding(hshelfImage, "CVE-1", "json", "sha256:aa"))
	w.Branch = "vuln-responder/src-yuanying-hshelf"

	r.Send(ctx, t0, w, recs)
	rec := recs[key]
	if rec.TaskID != "task-1" || rec.ContextID != "ctx-1" || rec.State != "submitted" || rec.SentAt != t0.Unix() || rec.Branch != w.Branch {
		t.Fatalf("record = %+v", rec)
	}
	if k, busy := Busy(recs); !busy || k != key {
		t.Fatalf("Busy = %q, %v", k, busy)
	}

	f.tasks["task-1"].State = "working"
	if !r.Poll(ctx, t0.Add(time.Minute), key, recs) || recs[key].State != "working" {
		t.Fatalf("the state did not follow the task: %+v", recs[key])
	}

	f.finish("task-1", "completed", reply("係が PR を出せなかった。scripts/ は書けない。",
		"outcome: waiting", "turn: user", "reason: scripts/update-longhorn.sh は書ける範囲の外"))
	r.Poll(ctx, t0.Add(2*time.Minute), key, recs)
	rec = recs[key]
	if rec.State != "completed" || rec.Outcome != "waiting" || rec.Turn != "user" ||
		rec.Reason != "scripts/update-longhorn.sh は書ける範囲の外" || rec.RepliedAt != t0.Add(2*time.Minute).Unix() || rec.Attempts != 0 {
		t.Errorf("record = %+v", rec)
	}
	if _, busy := Busy(recs); busy {
		t.Error("still busy after the task ended")
	}
}

// A reply without the result block, or with an outcome nobody knows, is a
// failure and is retried, not taken as done (契約 H).
func TestUnreadableReplyIsAFailure(t *testing.T) {
	ctx := context.Background()
	const key = "source:yuanying/hshelf"
	for _, tc := range []struct {
		name  string
		texts []string
	}{
		{"no block", []string{"VEX を書いた。https://github.com/yuanying/fleet-infra/pull/240"}},
		{"unknown outcome", []string{reply("終わった", "outcome: done")}},
		{"failed", []string{reply("github-writer が落ちていた", "outcome: failed", "reason: 503")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			r := newRequester(f)
			recs := map[string]state.Request{}
			r.Send(ctx, t0, hshelfWanted(finding(hshelfImage, "CVE-1", "json", "sha256:aa")), recs)
			f.finish("task-1", "completed", tc.texts...)
			r.Poll(ctx, t0.Add(time.Minute), key, recs)
			rec := recs[key]
			if rec.Outcome != OutcomeFailed || rec.Attempts != 1 || rec.NextAttempt != t0.Add(time.Minute+BackoffBase).Unix() {
				t.Errorf("record = %+v", rec)
			}
		})
	}
}

// Failures never give up: the wait doubles from 10 minutes and stops
// growing at the limit (ADR 0017).
func TestFailuresBackOffUpToTheLimit(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	f.sendErr = errors.New("503 Service Unavailable")
	r := newRequester(f)
	r.MaxBackoff = 24 * time.Hour
	recs := map[string]state.Request{}
	const key = "source:yuanying/hshelf"
	w := hshelfWanted(finding(hshelfImage, "CVE-1", "json", "sha256:aa"))

	clock := t0
	var waits []time.Duration
	for range 10 {
		r.Send(ctx, clock, w, recs)
		next := time.Unix(recs[key].NextAttempt, 0)
		waits = append(waits, next.Sub(clock))
		clock = next
	}
	want := []time.Duration{10 * time.Minute, 20 * time.Minute, 40 * time.Minute, 80 * time.Minute, 160 * time.Minute,
		320 * time.Minute, 640 * time.Minute, 1280 * time.Minute, 24 * time.Hour, 24 * time.Hour}
	if !slices.Equal(waits, want) {
		t.Errorf("waits = %v, want %v", waits, want)
	}
	if rec := recs[key]; rec.State != "error" || rec.Attempts != 10 {
		t.Errorf("record = %+v", rec)
	}

	// The next answer clears the failures.
	f.sendErr = nil
	r.Send(ctx, clock, w, recs)
	f.finish("task-1", "completed", reply("PR を出した", "outcome: pr", "pr: https://github.com/yuanying/hshelf/pull/3"))
	r.Poll(ctx, clock.Add(time.Minute), key, recs)
	if rec := recs[key]; rec.Attempts != 0 || rec.NextAttempt != 0 || rec.PR != "https://github.com/yuanying/hshelf/pull/3" {
		t.Errorf("record = %+v", rec)
	}
}

// A send that may have reached vuln-responder is not taken for refused: the
// target waits for vuln-responder's time limit, and the message carries the
// attempt's ID, saved before it went out (ADR 0017).
func TestUncertainSendWaitsForTheTaskTimeLimit(t *testing.T) {
	f := newFake()
	f.sendErr = &UncertainError{errors.New("connection reset by peer")}
	r := newRequester(f)
	recs := map[string]state.Request{}
	const key = "source:yuanying/hshelf"
	w := hshelfWanted(finding(hshelfImage, "CVE-1", "json", "sha256:aa"))

	r.Prepare(t0, w, recs)
	prepared := recs[key]
	if prepared.State != StateSending || prepared.AttemptID == "" || prepared.NextAttempt != t0.Add(UnsureWait).Unix() {
		t.Fatalf("prepared record = %+v", prepared)
	}
	r.Deliver(context.Background(), t0, w, recs)
	if f.sent[0].MessageID != prepared.AttemptID {
		t.Errorf("messageId = %q, want the attempt %q", f.sent[0].MessageID, prepared.AttemptID)
	}
	if rec := recs[key]; rec.State != StateUnsure || rec.NextAttempt != t0.Add(UnsureWait).Unix() {
		t.Errorf("record = %+v, want unsure until %v", rec, t0.Add(UnsureWait))
	}
}

func TestTaskFailures(t *testing.T) {
	ctx := context.Background()
	const key = "source:yuanying/hshelf"
	for _, st := range []string{"failed", "rejected"} {
		t.Run(st, func(t *testing.T) {
			f := newFake()
			r := newRequester(f)
			recs := map[string]state.Request{}
			r.Send(ctx, t0, hshelfWanted(finding(hshelfImage, "CVE-1", "json", "sha256:aa")), recs)
			f.finish("task-1", st)
			r.Poll(ctx, t0.Add(time.Minute), key, recs)
			if rec := recs[key]; rec.State != st || rec.Attempts != 1 {
				t.Errorf("record = %+v", rec)
			}
		})
	}
}

func TestTimeout(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := newRequester(f)
	recs := map[string]state.Request{}
	const key = "source:yuanying/hshelf"
	r.Send(ctx, t0, hshelfWanted(finding(hshelfImage, "CVE-1", "json", "sha256:aa")), recs)
	f.tasks["task-1"].State = "working"
	r.Poll(ctx, t0.Add(2*time.Hour), key, recs)
	if recs[key].State != "working" {
		t.Fatal("gave up before the time limit")
	}
	r.Poll(ctx, t0.Add(3*time.Hour+time.Second), key, recs)
	if rec := recs[key]; rec.State != "timeout" || rec.Attempts != 1 {
		t.Errorf("record = %+v", rec)
	}
}

func TestLostTask(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	r := newRequester(f)
	recs := map[string]state.Request{}
	const key = "source:yuanying/hshelf"
	r.Send(ctx, t0, hshelfWanted(finding(hshelfImage, "CVE-1", "json", "sha256:aa")), recs)

	// A network error while looking leaves the task running.
	f.getErr = errors.New("connection reset")
	r.Poll(ctx, t0.Add(time.Minute), key, recs)
	if recs[key].State != "submitted" {
		t.Errorf("a transient error ended the task: %+v", recs[key])
	}
	// The host no longer knowing the task is a failure.
	f.getErr = nil
	delete(f.tasks, "task-1")
	r.Poll(ctx, t0.Add(2*time.Minute), key, recs)
	if rec := recs[key]; rec.State != "error" || rec.Attempts != 1 {
		t.Errorf("record = %+v", rec)
	}
}

// The host numbers contexts and forgets unused ones; a context it no longer
// knows starts a new one. What a record of v0.5 kept as asked gives way to
// what is sent now.
func TestSendForgottenContext(t *testing.T) {
	f := newFake()
	r := newRequester(f)
	recs := map[string]state.Request{
		"source:yuanying/hshelf": {TargetType: "source", Target: "yuanying/hshelf", ContextID: "ctx-gone", State: "completed",
			Asked: []string{hshelfImage + "|CVE-1|json|sha256:aa"}},
	}
	cve1 := finding(hshelfImage, "CVE-1", "json", "sha256:aa")
	r.Send(context.Background(), t0, hshelfWanted(cve1), recs)
	if len(f.sent) != 2 || f.sent[0].ContextID != "ctx-gone" || f.sent[1].ContextID != "" {
		t.Fatalf("sent %+v", f.sent)
	}
	rec := recs["source:yuanying/hshelf"]
	if rec.ContextID != "ctx-1" || rec.State != "submitted" || rec.Asked != nil || !slices.Equal(rec.Sending, []string{cve1.Key()}) {
		t.Errorf("record = %+v", rec)
	}
}

func TestParseResult(t *testing.T) {
	tests := []struct {
		name  string
		texts []string
		want  Result
		ok    bool
	}{
		{"pr", []string{reply("PR を出した", "outcome: pr", "turn: user", "pr: https://github.com/yuanying/fleet-infra/pull/494", "reason: VEX upstream")},
			Result{Outcome: "pr", Turn: "user", PR: "https://github.com/yuanying/fleet-infra/pull/494", Reason: "VEX upstream"}, true},
		{"renovate", []string{reply("Renovate を起こした", "outcome: renovate-kicked", "turn: automation", "renovate-branch: renovate/longhorn-1.x", "x-new: ignored")},
			Result{Outcome: "renovate-kicked", Turn: "automation", RenovateBranch: "renovate/longhorn-1.x"}, true},
		// The last block wins, wherever it is among the parts.
		{"last block", []string{reply("a", "outcome: failed"), "status: " + reply("b", "outcome: waiting", "turn: someone", "reason: porkadot の版上げ")},
			Result{Outcome: "waiting", Reason: "porkadot の版上げ"}, true},
		{"pr from the text", []string{"https://github.com/yuanying/hshelf/pull/9 を出した\n" + ResultHeader + "\noutcome: pr"},
			Result{Outcome: "pr", PR: "https://github.com/yuanying/hshelf/pull/9"}, true},
		{"no block", []string{"PR を出した"}, Result{}, false},
		// A URL the tracker cannot read a pull request from is no pull
		// request: it would never be found merged or closed.
		{"pull request 0", []string{reply("出した", "outcome: pr", "pr: https://github.com/yuanying/fleet-infra/pull/0")}, Result{}, false},
		{"pr without a pull request", []string{reply("出した", "outcome: pr")}, Result{}, false},
		{"renovate without a branch", []string{reply("起こした", "outcome: renovate-kicked")}, Result{}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseResult(tc.texts)
			if (err == nil) != tc.ok || got != tc.want {
				t.Errorf("ParseResult = %+v, %v; want %+v, ok %v", got, err, tc.want, tc.ok)
			}
		})
	}
}

func TestBranchName(t *testing.T) {
	tests := []struct {
		target Target
		gen    int
		want   string
	}{
		{Target{Type: "source", Repository: "yuanying/hshelf"}, 0, "vuln-responder/src-yuanying-hshelf"},
		{Target{Type: "source", Repository: "yuanying/hshelf"}, 1, "vuln-responder/src-yuanying-hshelf"},
		{Target{Type: "image", Image: "index.docker.io/longhornio/longhorn-engine"}, 2, "vuln-responder/img-index-docker-io-longhornio-longhorn-engine-2"},
		{Target{Type: "image", Image: "registry.example:5000/x/y"}, 3, "vuln-responder/img-registry-example-5000-x-y-3"},
	}
	for _, tc := range tests {
		if got := BranchName(tc.target, tc.gen); got != tc.want {
			t.Errorf("BranchName(%v, %d) = %q, want %q", tc.target, tc.gen, got, tc.want)
		}
	}
}

func TestPayloadShape(t *testing.T) {
	w := Wanted{
		Target: Target{Type: "source", Repository: "yuanying/hshelf"},
		Findings: []Finding{
			finding("ghcr.io/yuanying/tumblr-like", "CVE-2", "json", "sha256:bb"),
			finding(hshelfImage, "CVE-1", "json", "sha256:aa"),
		},
		Branch: "vuln-responder/src-yuanying-hshelf",
	}
	text, data := Build(w, "vex-only", "https://grafana.example/d/vuln")
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"kind":"vuln-triage/v1","mode":"vex-only",` +
		`"target":{"type":"source","repository":"yuanying/hshelf","image":null},` +
		`"findings":[` +
		`{"vulnerabilityID":"CVE-1","severity":"CRITICAL","package":"json","installedVersion":"1.0","fixedVersion":"1.1","stage":"unfixed","vexState":"none","image":"ghcr.io/yuanying/hshelf","tag":"v1","digest":"sha256:aa","trigger":"triage","workloads":[{"namespace":"ns","kind":"ReplicaSet","name":"app-1","container":"app"}]},` +
		`{"vulnerabilityID":"CVE-2","severity":"CRITICAL","package":"json","installedVersion":"1.0","fixedVersion":"1.1","stage":"unfixed","vexState":"none","image":"ghcr.io/yuanying/tumblr-like","tag":"v1","digest":"sha256:bb","trigger":"triage","workloads":[{"namespace":"ns","kind":"ReplicaSet","name":"app-1","container":"app"}]}` +
		`],"dashboard":"https://grafana.example/d/vuln","vexFile":"security/vex/ghcr.io/yuanying/hshelf.openvex.json","branch":"vuln-responder/src-yuanying-hshelf"}`
	if string(b) != want {
		t.Errorf("payload:\n got %s\nwant %s", b, want)
	}

	for _, s := range []string{"yuanying/hshelf", "vex-only", "CVE-1", "CVE-2", "ghcr.io/yuanying/tumblr-like:v1", "json 1.0 → 1.1", "ns/ReplicaSet/app-1", "https://grafana.example/d/vuln", "PR",
		"branch: vuln-responder/src-yuanying-hshelf", ResultHeader + "\noutcome: pr | renovate-kicked | waiting | not-needed | failed"} {
		if !strings.Contains(text, s) {
			t.Errorf("text lacks %q:\n%s", s, text)
		}
	}

	_, data = Build(longhornWanted(finding("index.docker.io/longhornio/longhorn-engine", "CVE-9", "openssl", "sha256:ff")), "fix", "")
	b, _ = json.Marshal(data)
	for _, s := range []string{`"mode":"fix"`, `"target":{"type":"image","repository":null,"image":"index.docker.io/longhornio/longhorn-engine"}`, `"vexFile":"security/vex/index.docker.io/longhornio/longhorn-engine.openvex.json"`, `"dashboard":""`} {
		if !strings.Contains(string(b), s) {
			t.Errorf("payload lacks %s: %s", s, b)
		}
	}
}

func TestBuildBump(t *testing.T) {
	longhorn := "index.docker.io/longhornio/longhorn-engine"
	old := finding(longhorn, "CVE-9", "openssl", "sha256:ff")
	old.VexState = "upstream"
	w := longhornWanted(
		bumped(old, "fixed-upstream", "v1.13.1", "sha256:11", "https://github.com/yuanying/fleet-infra/pull/245"),
		finding(longhorn, "CVE-10", "zlib", "sha256:ff"),
	)
	text, data := Build(w, "fix", "")
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		`"trigger":"bump","fixedInTag":"v1.13.1","fixedInDigest":"sha256:11","renovatePRs":["https://github.com/yuanying/fleet-infra/pull/245"]`,
		`"vulnerabilityID":"CVE-10","severity":"CRITICAL","package":"zlib","installedVersion":"1.0","fixedVersion":"1.1","stage":"unfixed","vexState":"none","image":"index.docker.io/longhornio/longhorn-engine","tag":"v1","digest":"sha256:ff","trigger":"triage","workloads"`,
	} {
		if !strings.Contains(string(b), s) {
			t.Errorf("payload lacks %s:\n%s", s, b)
		}
	}
	for _, s := range []string{
		"直った版", "版を、その版に上げる PR", "v1.13.1", "sha256:11", "段階 fixed-upstream", "注釈 upstream",
		"https://github.com/yuanying/fleet-infra/pull/245", "それで足りるなら新しい PR は出さず",
		"まだ解決していない", "CVE-10",
	} {
		if !strings.Contains(text, s) {
			t.Errorf("text lacks %q:\n%s", s, text)
		}
	}

	// Only bumps: no section about new findings.
	text, _ = Build(longhornWanted(bumped(old, "fixed-upstream", "v1.13.1", "sha256:11")), "fix", "")
	if strings.Contains(text, "まだ解決していない") || strings.Contains(text, "Renovate") {
		t.Errorf("text of a bump alone:\n%s", text)
	}
}

func TestPullRequestURLAndSummary(t *testing.T) {
	tests := []struct {
		texts       []string
		pr, summary string
	}{
		{nil, "", ""},
		{[]string{"判断できなかった。\n理由は…"}, "", "判断できなかった。"},
		{[]string{"\n\nVEX を書いた\n", `{"sources":[{"url":"https://github.com/yuanying/fleet-infra/pull/7"}]}`}, "https://github.com/yuanying/fleet-infra/pull/7", "VEX を書いた"},
		{[]string{"see https://github.com/yuanying/fleet-infra/pull/240.", "https://github.com/yuanying/hshelf/pull/3"}, "https://github.com/yuanying/fleet-infra/pull/240", "see https://github.com/yuanying/fleet-infra/pull/240."},
		{[]string{strings.Repeat("あ", 300)}, "", strings.Repeat("あ", 200) + "…"},
	}
	for _, tc := range tests {
		if got := PullRequestURL(tc.texts); got != tc.pr {
			t.Errorf("PullRequestURL(%q) = %q, want %q", tc.texts, got, tc.pr)
		}
		if got := Summary(tc.texts); got != tc.summary {
			t.Errorf("Summary(%q) = %q, want %q", tc.texts, got, tc.summary)
		}
	}
}
