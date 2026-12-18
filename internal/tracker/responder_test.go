package tracker

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/yuanying/vuln-tracker/internal/annotation"
	"github.com/yuanying/vuln-tracker/internal/digest"
	"github.com/yuanying/vuln-tracker/internal/github"
	"github.com/yuanying/vuln-tracker/internal/imageref"
	"github.com/yuanying/vuln-tracker/internal/pipeline"
	"github.com/yuanying/vuln-tracker/internal/responder"
	"github.com/yuanying/vuln-tracker/internal/stage"
	"github.com/yuanying/vuln-tracker/internal/state"
)

var (
	hshelfRef   = imageref.Ref{Registry: "ghcr.io", Repository: "yuanying/hshelf", Tag: "1.0.0", Digest: "sha256:aa"}
	longhornRef = imageref.Ref{Registry: "index.docker.io", Repository: "longhornio/longhorn-engine", Tag: "v1.13.0", Digest: "sha256:ee"}
)

const (
	hshelfKey   = "source:yuanying/hshelf"
	longhornKey = "image:index.docker.io/longhornio/longhorn-engine"
)

func critical(img imageref.Ref, id string, st stage.Stage) Finding {
	return Finding{Image: img, Vuln: Vuln{ID: id, Package: "libexpat1", InstalledVersion: "2.7.1", FixedVersion: "2.7.3", Severity: "CRITICAL"}, Stage: st, Fixable: true}
}

func responderViews() []ImageView {
	return []ImageView{
		{Ref: hshelfRef, SelfBuilt: true, Source: "https://github.com/yuanying/hshelf"},
		{Ref: longhornRef, Candidates: []CandidateView{
			{CandidateRef: CandidateRef{Kind: stage.Upstream, Tag: "v1.13.1", Digest: "sha256:e1"}, Result: stage.Scanned},
		}},
	}
}

func convergeOn(findings []Finding, records map[string]state.Request) convergeInput {
	tokyo, _ := time.LoadLocation("Asia/Tokyo")
	if records == nil {
		records = map[string]state.Request{}
	}
	return convergeInput{
		Snapshot:   Snapshot{At: now, Findings: findings, Images: responderViews(), Synced: true},
		Records:    records,
		Now:        now,
		Mode:       "fix",
		Severities: map[string]bool{"CRITICAL": true},
		Location:   tokyo,
		OpenPRs:    map[string][]github.PullRequest{},
		Replies:    map[string]github.PullRequest{},
	}
}

func dueKeys(c convergence) []string {
	var out []string
	for _, w := range c.Due {
		out = append(out, w.Target.Key())
	}
	return out
}

// answered is the record of a request that was answered with outcome, for
// the findings as they are now.
func answered(target responder.Target, sentAt time.Time, outcome string, findings ...Finding) state.Request {
	rec := state.Request{TargetType: target.Type, Target: target.Name(), TaskID: "task-1", State: "completed", Outcome: outcome,
		SentAt: sentAt.Unix(), UpdatedAt: sentAt.Unix(), RepliedAt: sentAt.Unix()}
	for _, f := range findings {
		view := ImageView{}
		for _, v := range responderViews() {
			if v.Ref == f.Image {
				view = v
			}
		}
		rec.Sending = append(rec.Sending, requestFinding(f, view, "fix").Key())
	}
	return rec
}

var (
	longhornTarget = responder.Target{Type: "image", Image: "index.docker.io/longhornio/longhorn-engine"}
)

// Whose turn a finding waits for follows from the finding alone before any
// request (ADR 0017): only what is vuln-responder's to answer is asked.
func TestConvergeTurnsOfFindings(t *testing.T) {
	notAffected := critical(hshelfRef, "CVE-NA", stage.Unfixed)
	notAffected.Annotation = &annotation.Annotation{State: "not-exploitable", Status: "not_affected"}
	upstreamVEX := critical(hshelfRef, "CVE-VEX", stage.Unfixed)
	upstreamVEX.Annotation = &annotation.Annotation{State: "upstream", Status: "affected", ReviewBy: "2026-11-30"}
	unfixable := critical(hshelfRef, "CVE-NOFIX", stage.Unfixed)
	unfixable.Fixable, unfixable.Vuln.FixedVersion = false, ""
	withPR := critical(hshelfRef, "CVE-PR", stage.Unfixed)
	withPR.Pipeline.SourcePRs = []pipeline.PR{{PullRequest: github.PullRequest{URL: "https://github.com/yuanying/hshelf/pull/3", State: github.StateOpen}}}
	high := critical(hshelfRef, "CVE-HIGH", stage.Unfixed)
	high.Vuln.Severity = "HIGH"

	tests := []struct {
		f   Finding
		who string
	}{
		{notAffected, WhoNone},
		{high, WhoNone},
		{critical(hshelfRef, "CVE-PENDING", stage.Pending), WhoUnknown},
		{critical(hshelfRef, "CVE-IN-GIT", stage.InGit), WhoUser},
		{critical(hshelfRef, "CVE-IN-MAIN", stage.FixedInMain), WhoAutomation},
		{withPR, WhoUser},
		{upstreamVEX, WhoUpstream},
		{unfixable, WhoUpstream},
		{critical(hshelfRef, "CVE-NEW", stage.Unfixed), WhoResponder},
		// Old or new: the first-seen time does not matter any more.
		{critical(longhornRef, "CVE-OLD", stage.FixedUpstream), WhoResponder},
	}
	var findings []Finding
	for _, tc := range tests {
		findings = append(findings, tc.f)
	}
	got := converge(convergeOn(findings, nil))
	for i, tc := range tests {
		if got.Turns[i].Who != tc.who {
			t.Errorf("%s: who = %q (%s), want %q", tc.f.Vuln.ID, got.Turns[i].Who, got.Turns[i].Reason, tc.who)
		}
	}
	// Each target is asked about what is vuln-responder's only.
	var asked []string
	for _, w := range got.Due {
		for _, f := range w.Findings {
			asked = append(asked, w.Target.Key()+" "+f.VulnerabilityID+" "+f.Trigger)
		}
	}
	want := []string{longhornKey + " CVE-OLD bump", hshelfKey + " CVE-NEW triage"}
	if strings.Join(asked, ",") != strings.Join(want, ",") {
		t.Errorf("asked %v, want %v", asked, want)
	}
}

// An answer that leaves the finding as it was (waiting: vuln-responder could
// not open a pull request) stands until the situation changes, or for 7 days
// (ADR 0017). This is what left Longhorn's Critical findings unasked.
func TestConvergeWaitingIsAskedAgainWhenTheSituationChanges(t *testing.T) {
	f := critical(longhornRef, "SUSE-SU-2026:4619-1", stage.FixedUpstream)
	rec := answered(longhornTarget, now.Add(-24*time.Hour), responder.OutcomeWaiting, f)
	rec.Turn, rec.Reason = "user", "scripts/update-longhorn.sh は書ける範囲の外"

	in := convergeOn([]Finding{f}, map[string]state.Request{longhornKey: rec})
	got := converge(in)
	if len(got.Due) != 0 || got.Turns[0].Who != WhoUser {
		t.Fatalf("asked again with nothing changed: due %v, turn %+v", dueKeys(got), got.Turns[0])
	}

	changes := map[string]func(*convergeInput){
		"a new fixed version upstream": func(in *convergeInput) {
			in.Snapshot.Images[1].Candidates[0].CandidateRef = CandidateRef{Kind: stage.Upstream, Tag: "v1.13.2", Digest: "sha256:e2"}
		},
		"a new version running": func(in *convergeInput) {
			in.Snapshot.Findings[0].Image.Digest = "sha256:ef"
			in.Snapshot.Images[1].Ref.Digest = "sha256:ef"
		},
		"seven days": func(in *convergeInput) {
			in.Now = now.Add(6 * 24 * time.Hour)
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			in := convergeOn([]Finding{f}, map[string]state.Request{longhornKey: rec})
			change(&in)
			got := converge(in)
			if want := []string{longhornKey}; strings.Join(dueKeys(got), ",") != strings.Join(want, ",") || got.Turns[0].Who != WhoResponder {
				t.Errorf("due %v, turn %+v; want %v", dueKeys(got), got.Turns[0], want)
			}
		})
	}
}

// A pull request open on the target's branch is the user's to review: the
// target is not asked (契約 H).
func TestConvergeDoesNotAskWhileTheBranchHasAnOpenPR(t *testing.T) {
	f := critical(longhornRef, "CVE-1", stage.FixedUpstream)
	in := convergeOn([]Finding{f}, nil)
	in.OpenPRs["yuanying/fleet-infra"] = []github.PullRequest{{
		URL: "https://github.com/yuanying/fleet-infra/pull/494", State: github.StateOpen,
		HeadRef: "vuln-responder/img-index-docker-io-longhornio-longhorn-engine",
	}}
	got := converge(in)
	if len(got.Due) != 0 || got.Turns[0].Who != WhoUser || !strings.Contains(got.Turns[0].Reason, "/pull/494") {
		t.Errorf("due %v, turn %+v", dueKeys(got), got.Turns[0])
	}
}

// What a pull request vuln-responder opened or a Renovate run did not
// resolve is asked again once it is merged or closed, or once Renovate
// stays silent for a day (ADR 0017).
func TestConvergeAsksAgainWhenTheAnswerDidNotResolve(t *testing.T) {
	f := critical(longhornRef, "CVE-1", stage.FixedUpstream)
	const pr = "https://github.com/yuanying/fleet-infra/pull/600"
	const renovateBranch = "renovate/longhorn-1.x"
	prRec := answered(longhornTarget, now.Add(-time.Hour), responder.OutcomePR, f)
	prRec.PR = pr
	kicked := answered(longhornTarget, now.Add(-time.Hour), responder.OutcomeRenovateKicked, f)
	kicked.RenovateBranch = renovateBranch

	tests := []struct {
		name  string
		rec   state.Request
		setup func(*convergeInput)
		who   string
		due   bool
	}{
		{"pr not yet read", prRec, func(*convergeInput) {}, WhoUser, false},
		// A pull request that cannot be read must not hold the finding for
		// good: after a day the target is asked again (and its branch
		// looked at before that).
		{"pr unreadable for a day", prRec, func(in *convergeInput) { in.Now = now.Add(24 * time.Hour) }, WhoResponder, true},
		{"pr merged", prRec, func(in *convergeInput) { in.Replies[pr] = github.PullRequest{URL: pr, State: github.StateMerged} }, WhoResponder, true},
		{"pr closed", prRec, func(in *convergeInput) { in.Replies[pr] = github.PullRequest{URL: pr, State: github.StateClosed} }, WhoResponder, true},
		{"renovate pending", kicked, func(*convergeInput) {}, WhoAutomation, false},
		{"renovate opened its PR", kicked, func(in *convergeInput) {
			in.OpenPRs["yuanying/fleet-infra"] = []github.PullRequest{{URL: "https://github.com/yuanying/fleet-infra/pull/601", State: github.StateOpen, HeadRef: renovateBranch}}
		}, WhoUser, false},
		{"renovate silent for a day", kicked, func(in *convergeInput) { in.Now = now.Add(24 * time.Hour) }, WhoResponder, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := convergeOn([]Finding{f}, map[string]state.Request{longhornKey: tc.rec})
			tc.setup(&in)
			got := converge(in)
			if got.Turns[0].Who != tc.who || (len(got.Due) == 1) != tc.due {
				t.Errorf("turn %+v, due %v; want %s, due %v", got.Turns[0], dueKeys(got), tc.who, tc.due)
			}
		})
	}
}

// An upstream annotation holds the finding until its review-by date, then
// asks again (ADR 0017).
func TestConvergeAsksAgainAfterTheReviewByDate(t *testing.T) {
	f := critical(longhornRef, "CVE-1", stage.FixedUpstream)
	f.Annotation = &annotation.Annotation{State: "upstream", Status: "affected", ReviewBy: "2026-10-26"}
	f.VexExpired = true
	rec := answered(longhornTarget, now.Add(-5*24*time.Hour), responder.OutcomePR, f)
	rec.PR = "https://github.com/yuanying/fleet-infra/pull/494"
	got := converge(convergeOn([]Finding{f}, map[string]state.Request{longhornKey: rec}))
	if len(got.Due) != 1 || got.Turns[0].Who != WhoResponder {
		t.Errorf("due %v, turn %+v", dueKeys(got), got.Turns[0])
	}
}

// A failure is retried when its wait is over, however many came before
// (ADR 0017).
func TestConvergeRetriesAFailureAfterItsWait(t *testing.T) {
	f := critical(longhornRef, "CVE-1", stage.FixedUpstream)
	rec := answered(longhornTarget, now.Add(-time.Hour), responder.OutcomeFailed, f)
	rec.Attempts, rec.NextAttempt = 12, now.Add(time.Hour).Unix()
	in := convergeOn([]Finding{f}, map[string]state.Request{longhornKey: rec})
	if got := converge(in); len(got.Due) != 0 || got.Turns[0].Who != WhoResponder {
		t.Errorf("before the wait: due %v, turn %+v", dueKeys(got), got.Turns[0])
	}
	in.Now = now.Add(time.Hour)
	if got := converge(in); len(got.Due) != 1 {
		t.Errorf("after the wait: due %v", dueKeys(got))
	}
}

// fakeResponder is vuln-responder's A2A host as an HTTP server: SendMessage
// starts a task, GetTask finds it completed with reply.
type fakeResponder struct {
	mu       sync.Mutex
	reply    string
	messages []map[string]any
}

func (f *fakeResponder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Method string         `json:"method"`
		Params map[string]any `json:"params"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer a2a-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var result string
	switch req.Method {
	case "SendMessage":
		f.messages = append(f.messages, req.Params["message"].(map[string]any))
		result = fmt.Sprintf(`{"task":{"id":"task-%d","contextId":"ctx-1","status":{"state":"TASK_STATE_SUBMITTED"}}}`, len(f.messages))
	case "GetTask":
		text, _ := json.Marshal(f.reply)
		result = fmt.Sprintf(`{"id":%q,"contextId":"ctx-1","status":{"state":"TASK_STATE_COMPLETED"},"artifacts":[{"parts":[{"text":%s}]}]}`, req.Params["id"], text)
	}
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":%s}`, result)
}

// data are the data parts of the messages sent.
func (f *fakeResponder) data() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []map[string]any
	for _, m := range f.messages {
		out = append(out, m["parts"].([]any)[1].(map[string]any)["data"].(map[string]any))
	}
	return out
}

func newResponderTracker(t *testing.T, url string, store *memStore, repos *fakeRepos, clock *time.Time) *Tracker {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("a2a-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	tokyo, _ := time.LoadLocation("Asia/Tokyo")
	sched, _ := digest.ParseSchedule("Mon 09:00", tokyo)
	tr := &Tracker{
		Store:  store,
		Slack:  &fakeSlack{},
		GitHub: repos,
		Responder: &responder.Requester{
			Client:      &responder.Client{URL: url, TokenFile: tokenFile},
			Mode:        "fix",
			TaskTimeout: time.Hour,
			Log:         logr.Discard(),
		},
		Metrics: NewMetrics(prometheus.NewRegistry()),
		Log:     logr.Discard(),
		Now:     func() time.Time { return *clock },
		Config: Config{
			FleetInfra:       Repo{Name: "yuanying/fleet-infra", Branch: "main"},
			Manifests:        []Repo{{Name: "yuanying/fleet-infra", Branch: "main"}, {Name: "yuanying/k8s-manifests-fraction", Branch: "master"}},
			DetailSeverities: map[string]bool{"CRITICAL": true},
			Location:         tokyo,
			Schedule:         sched,
		},
	}
	if err := tr.LoadState(context.Background()); err != nil {
		t.Fatal(err)
	}
	return tr
}

func setSnapshot(tr *Tracker, findings ...Finding) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.snapshot = Snapshot{At: now, Findings: findings, Images: responderViews(), Synced: true}
	tr.hasSnapshot = true
}

// A branch whose pull request was merged is not pushed to again: the request
// names the next generation, and the record keeps it (契約 H).
func TestTrackerNamesTheNextBranchAfterAMergedPR(t *testing.T) {
	fake := &fakeResponder{reply: "PR を出した\n" + responder.ResultHeader + "\noutcome: pr\npr: https://github.com/yuanying/fleet-infra/pull/700"}
	hs := httptest.NewServer(fake)
	defer hs.Close()
	const branch = "vuln-responder/img-index-docker-io-longhornio-longhorn-engine"
	repos := &fakeRepos{branches: map[string][]github.PullRequest{
		"yuanying/fleet-infra " + branch: {{URL: "https://github.com/yuanying/fleet-infra/pull/494", State: github.StateMerged, HeadRef: branch}},
	}}
	clock := now
	store := &memStore{}
	tr := newResponderTracker(t, hs.URL, store, repos, &clock)
	setSnapshot(tr, critical(longhornRef, "CVE-1", stage.FixedUpstream))

	tr.RespondOnce(context.Background())
	data := fake.data()
	if len(data) != 1 || data[0]["branch"] != branch+"-2" {
		t.Fatalf("data parts: %v", data)
	}
	if rec := store.saved.Requests[longhornKey]; rec.Generation != 2 || rec.Branch != branch+"-2" {
		t.Errorf("record = %+v", rec)
	}
}

// A request answered with the result block is recorded, and the next one
// waits for the situation to change (ADR 0017).
func TestTrackerRecordsTheAnswer(t *testing.T) {
	fake := &fakeResponder{reply: "係は PR を出せない\n" + responder.ResultHeader + "\noutcome: waiting\nturn: user\nreason: scripts/ は書ける範囲の外"}
	hs := httptest.NewServer(fake)
	defer hs.Close()
	clock := now
	store := &memStore{}
	tr := newResponderTracker(t, hs.URL, store, &fakeRepos{}, &clock)
	ctx := context.Background()

	// Nothing is asked before the first evaluation.
	tr.RespondOnce(ctx)
	if len(fake.data()) != 0 {
		t.Fatal("sent before any evaluation")
	}
	setSnapshot(tr, critical(longhornRef, "CVE-1", stage.FixedUpstream))
	for range 5 {
		tr.RespondOnce(ctx)
		clock = clock.Add(time.Minute)
	}
	if n := len(fake.data()); n != 1 {
		t.Fatalf("sent %d requests, want 1", n)
	}
	rec := store.saved.Requests[longhornKey]
	if rec.Outcome != "waiting" || rec.Turn != "user" || rec.Reason != "scripts/ は書ける範囲の外" {
		t.Errorf("record = %+v", rec)
	}

	c := &Collector{Snapshot: func() (Snapshot, bool) { return Snapshot{}, true }, Requests: tr.ResponderRequests}
	want := `
# HELP vuln_tracker_responder_request_info A request to vuln-responder for one target, as last seen. The value is when its state last changed (unix seconds).
# TYPE vuln_tracker_responder_request_info gauge
vuln_tracker_responder_request_info{pr="",state="completed",target="index.docker.io/longhornio/longhorn-engine",target_type="image"} ` + fmt.Sprint(float64(now.Add(time.Minute).Unix())) + `
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want), "vuln_tracker_responder_request_info"); err != nil {
		t.Error(err)
	}
}

// The state v0.5 wrote, with findings kept as asked for good, still loads;
// what it asked about stands as the last request, and is asked again after
// the 7 days of a review (ADR 0017).
func TestTrackerReadsTheStateOfV05(t *testing.T) {
	sentAt := now.Add(-3 * 24 * time.Hour).Unix()
	old := fmt.Sprintf(`{"initialized":true,"seen":{},"digest":{"sentAt":0,"findings":{}},"requests":{%q:{
		"type":"image","target":"index.docker.io/longhornio/longhorn-engine","contextId":"ctx-0","taskId":"task-0","state":"completed",
		"asked":["index.docker.io/longhornio/longhorn-engine|CVE-1|libexpat1|fixed-upstream"],
		"summary":"PR を出せなかった","sentAt":%d,"updatedAt":%d}}}`, longhornKey, sentAt, sentAt)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(old))
	_ = zw.Close()
	st, err := state.Decode(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	fake := &fakeResponder{reply: "x\n" + responder.ResultHeader + "\noutcome: waiting"}
	hs := httptest.NewServer(fake)
	defer hs.Close()
	clock := now
	store := &memStore{saved: st}
	tr := newResponderTracker(t, hs.URL, store, &fakeRepos{}, &clock)
	setSnapshot(tr, critical(longhornRef, "CVE-1", stage.FixedUpstream))

	tr.RespondOnce(context.Background())
	if n := len(fake.data()); n != 0 {
		t.Fatalf("asked again within 7 days: %d", n)
	}
	clock = now.Add(4 * 24 * time.Hour)
	tr.RespondOnce(context.Background())
	if n := len(fake.data()); n != 1 {
		t.Fatalf("not asked after 7 days: %d", n)
	}
	if rec := store.saved.Requests[longhornKey]; rec.Asked != nil {
		t.Errorf("record = %+v", rec)
	}
}

// Off by default: without a responder nothing is asked and nothing recorded.
func TestTrackerRequestsOff(t *testing.T) {
	store := &memStore{}
	slack := &fakeSlack{}
	tokyo, _ := time.LoadLocation("Asia/Tokyo")
	sched, _ := digest.ParseSchedule("Mon 09:00", tokyo)
	clock := now
	tr := &Tracker{Store: store, Slack: slack, Log: logr.Discard(), Now: func() time.Time { return clock },
		Config: Config{DetailSeverities: map[string]bool{"CRITICAL": true}, Location: tokyo, Schedule: sched}}
	ctx := context.Background()
	if err := tr.LoadState(ctx); err != nil {
		t.Fatal(err)
	}
	setSnapshot(tr, critical(longhornRef, "CVE-1", stage.FixedUpstream))
	tr.RespondOnce(ctx)
	if n := len(tr.ResponderRequests()); n != 0 {
		t.Errorf("%d requests recorded while off", n)
	}
	clock = time.Date(2026, 11, 2, 9, 0, 1, 0, tokyo)
	tr.DigestOnce(ctx)
	if len(slack.sent) != 1 || strings.Contains(slack.sent[0], "vuln-responder への依頼") {
		t.Errorf("digest while off:\n%v", slack.sent)
	}
}

func TestCollectorRequests(t *testing.T) {
	c := &Collector{
		Snapshot: func() (Snapshot, bool) { return Snapshot{}, false },
		Requests: func() map[string]state.Request {
			return map[string]state.Request{
				"source:yuanying/hshelf": {TargetType: "source", Target: "yuanying/hshelf", State: "working", UpdatedAt: 100},
			}
		},
	}
	want := `
# HELP vuln_tracker_responder_request_info A request to vuln-responder for one target, as last seen. The value is when its state last changed (unix seconds).
# TYPE vuln_tracker_responder_request_info gauge
vuln_tracker_responder_request_info{pr="",state="working",target="yuanying/hshelf",target_type="source"} 100
`
	if err := testutil.CollectAndCompare(c, strings.NewReader(want)); err != nil {
		t.Error(err)
	}
}

// An attempt that cannot be saved is not sent: after a restart it would be
// sent again (ADR 0017).
func TestTrackerDoesNotSendWhatItCannotSave(t *testing.T) {
	fake := &fakeResponder{reply: "x\n" + responder.ResultHeader + "\noutcome: waiting"}
	hs := httptest.NewServer(fake)
	defer hs.Close()
	clock := now
	store := &memStore{}
	tr := newResponderTracker(t, hs.URL, store, &fakeRepos{}, &clock)
	setSnapshot(tr, critical(longhornRef, "CVE-1", stage.FixedUpstream))
	store.failing = true

	tr.RespondOnce(context.Background())
	if n := len(fake.data()); n != 0 {
		t.Fatalf("sent %d requests that were not saved", n)
	}
	if rec, ok := tr.ResponderRequests()[longhornKey]; ok {
		t.Errorf("an attempt that was not saved is kept: %+v", rec)
	}
}

// An attempt found saved but not settled after a restart may have been
// delivered: it is not sent again before vuln-responder's time limit, and
// then only after the branch is looked at (ADR 0017).
func TestTrackerWaitsOnAnAttemptThatMayHaveGoneOut(t *testing.T) {
	fake := &fakeResponder{reply: "x\n" + responder.ResultHeader + "\noutcome: waiting"}
	hs := httptest.NewServer(fake)
	defer hs.Close()
	f := critical(longhornRef, "CVE-1", stage.FixedUpstream)
	rec := answered(longhornTarget, now, "", f)
	rec.TaskID, rec.State, rec.AttemptID = "", responder.StateSending, "attempt-1"
	rec.NextAttempt = now.Add(responder.UnsureWait).Unix()
	st := state.New()
	st.Requests[longhornKey] = rec
	clock := now.Add(time.Minute)
	repos := &fakeRepos{}
	tr := newResponderTracker(t, hs.URL, &memStore{saved: st}, repos, &clock)
	setSnapshot(tr, f)

	tr.RespondOnce(context.Background())
	if n := len(fake.data()); n != 0 || repos.called("branch") != 0 {
		t.Fatalf("sent %d, read the branch %d times within the time limit", n, repos.called("branch"))
	}
	clock = now.Add(responder.UnsureWait)
	tr.RespondOnce(context.Background())
	if n := len(fake.data()); n != 1 || repos.called("branch") == 0 {
		t.Errorf("after the time limit: sent %d, read the branch %d times", n, repos.called("branch"))
	}
}

// Reading the branch keeps failing while GitHub is down: the reads back off
// per target, are bounded per pass, and are counted (ADR 0017, ADR 0014).
func TestTrackerBacksOffFailingBranchReads(t *testing.T) {
	fake := &fakeResponder{reply: "x\n" + responder.ResultHeader + "\noutcome: waiting"}
	hs := httptest.NewServer(fake)
	defer hs.Close()
	repos := &fakeRepos{branchErr: errors.New("502 Bad Gateway")}
	clock := now
	tr := newResponderTracker(t, hs.URL, &memStore{}, repos, &clock)
	setSnapshot(tr, critical(longhornRef, "CVE-1", stage.FixedUpstream), critical(hshelfRef, "CVE-2", stage.Unfixed))

	for range 12 * 60 {
		tr.RespondOnce(context.Background())
		clock = clock.Add(time.Minute)
	}
	// Each target: 10, 20, 40, … minutes apart, so 7 reads in 12 hours.
	if n := repos.called("branch"); n > 2*7 {
		t.Errorf("read the branches %d times in 12 hours", n)
	}
	if n := testutil.ToFloat64(tr.Metrics.SyncErrors.WithLabelValues("pull-requests")); n != float64(repos.called("branch")) {
		t.Errorf("counted %v failures of %d reads", n, repos.called("branch"))
	}
	if rec := tr.ResponderRequests()[longhornKey]; rec.BranchFailures == 0 || rec.BranchNext <= clock.Unix()-3600 {
		t.Errorf("the failures are not recorded: %+v", rec)
	}
	if len(fake.data()) != 0 {
		t.Error("asked without reading the branch")
	}
}

// A target whose first 20 branch names were used gets its request on the
// 21st, the search going on across passes within the reads a pass may make
// (ADR 0017).
func TestTrackerFindsAFreeBranchAcrossPasses(t *testing.T) {
	fake := &fakeResponder{reply: "x\n" + responder.ResultHeader + "\noutcome: waiting"}
	hs := httptest.NewServer(fake)
	defer hs.Close()
	const branch = "vuln-responder/img-index-docker-io-longhornio-longhorn-engine"
	used := map[string][]github.PullRequest{}
	for gen := 1; gen <= 20; gen++ {
		b := branch
		if gen > 1 {
			b = fmt.Sprintf("%s-%d", branch, gen)
		}
		used["yuanying/fleet-infra "+b] = []github.PullRequest{{URL: fmt.Sprintf("https://github.com/yuanying/fleet-infra/pull/%d", gen), State: github.StateMerged, HeadRef: b}}
	}
	repos := &fakeRepos{branches: used}
	clock := now
	tr := newResponderTracker(t, hs.URL, &memStore{}, repos, &clock)
	setSnapshot(tr, critical(longhornRef, "CVE-1", stage.FixedUpstream))

	for pass := 0; pass < 10 && len(fake.data()) == 0; pass++ {
		before := repos.called("branch")
		tr.RespondOnce(context.Background())
		if n := repos.called("branch") - before; n > branchReadsPerPass {
			t.Fatalf("pass %d read %d branches", pass, n)
		}
		clock = clock.Add(time.Minute)
	}
	if got := tr.ResponderRequests()[longhornKey].Branch; got != branch+"-21" {
		t.Errorf("asked on branch %q, want the 21st", got)
	}
}

// A target whose branch was only looked at has no request to show: no
// request_info series with empty labels (ADR 0005).
func TestNoRequestInfoBeforeARequest(t *testing.T) {
	c := &Collector{
		Snapshot: func() (Snapshot, bool) { return Snapshot{}, false },
		Requests: func() map[string]state.Request {
			return map[string]state.Request{longhornKey: {Generation: 3, BranchFailures: 1, BranchNext: now.Unix()}}
		},
	}
	if n := testutil.CollectAndCount(c, "vuln_tracker_responder_request_info"); n != 0 {
		t.Errorf("%d request_info series for a target never asked", n)
	}
}
