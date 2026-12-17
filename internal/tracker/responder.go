package tracker

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/yuanying/vuln-tracker/internal/digest"
	"github.com/yuanying/vuln-tracker/internal/github"
	"github.com/yuanying/vuln-tracker/internal/pipeline"
	"github.com/yuanying/vuln-tracker/internal/responder"
	"github.com/yuanying/vuln-tracker/internal/stage"
	"github.com/yuanying/vuln-tracker/internal/state"
)

// Whose turn a finding waits for (契約 H, ADR 0017).
const (
	// WhoResponder: vuln-responder is to be asked, or is being asked.
	WhoResponder = "responder"
	// WhoUser: a person is to move: review a pull request, apply, decide.
	WhoUser = "user"
	// WhoUpstream: the fix is to come from upstream.
	WhoUpstream = "upstream"
	// WhoAutomation: a machine is to move: a release, Renovate.
	WhoAutomation = "automation"
	// WhoUnknown: the tracker cannot tell, as a scan is missing.
	WhoUnknown = "unknown"
	// WhoNone: nothing is left to do, or the finding is not followed.
	WhoNone = "none"
)

const (
	// DefaultReviewInterval is how long an answer stands before the
	// target is asked again when nothing changed (ADR 0017).
	DefaultReviewInterval = 7 * 24 * time.Hour
	// renovateWait is how long Renovate has to open its pull request after
	// vuln-responder kicked it, before the target is asked again.
	renovateWait = 24 * time.Hour
	// goneHold is how long a followed finding that went missing with its
	// image is shown as unknown, waiting for a scan of what replaced it.
	goneHold = 24 * time.Hour
	// maxGenerations bounds the branch names tried before asking.
	maxGenerations = 20
)

// sourceRepository reads "<owner>/<repo>" from a GitHub source URL.
func sourceRepository(source string) (string, bool) {
	rest, ok := strings.CutPrefix(source, "https://github.com/")
	if !ok {
		return "", false
	}
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", false
	}
	return parts[0] + "/" + strings.TrimSuffix(parts[1], ".git"), true
}

// fixedIn is the candidate that put a finding at its stage: the release for
// fixed-in-release, the upstream version for fixed-upstream.
func fixedIn(view ImageView, st stage.Stage) (CandidateRef, bool) {
	kind := stage.Release
	if st == stage.FixedUpstream {
		kind = stage.Upstream
	}
	for _, c := range view.Candidates {
		if c.Kind == kind {
			return c.CandidateRef, true
		}
	}
	return CandidateRef{}, false
}

// targetOf is who a finding is asked of: the source repository of an image
// built here, or else the image (ADR 0009).
func targetOf(f Finding, view ImageView) responder.Target {
	if repo, ok := sourceRepository(view.Source); ok && view.SelfBuilt {
		return responder.Target{Type: "source", Repository: repo}
	}
	return responder.Target{Type: "image", Image: f.Image.Name()}
}

// requestFinding is a finding as a request carries it (ADR 0011). With mode
// fix, a finding whose stage reached a fixed version asks for a bump.
func requestFinding(f Finding, view ImageView, mode string) responder.Finding {
	rf := responder.Finding{
		VulnerabilityID:  f.Vuln.ID,
		Severity:         f.Vuln.Severity,
		Package:          f.Vuln.Package,
		InstalledVersion: f.Vuln.InstalledVersion,
		FixedVersion:     f.Vuln.FixedVersion,
		Stage:            string(f.Stage),
		VexState:         f.VexState(),
		Image:            f.Image.Name(),
		Tag:              f.Image.Tag,
		Digest:           f.Image.Digest,
		Trigger:          responder.TriggerTriage,
		RenovatePRs:      slices.Clone(view.RenovatePRs),
	}
	if mode == "fix" && (f.Stage == stage.FixedInRelease || f.Stage == stage.FixedUpstream) {
		rf.Trigger = responder.TriggerBump
		if c, ok := fixedIn(view, f.Stage); ok {
			rf.FixedInTag, rf.FixedInDigest = c.Tag, c.Digest
		}
	}
	for _, wl := range view.Workloads {
		r := responder.Workload(wl)
		if !slices.Contains(rf.Workloads, r) {
			rf.Workloads = append(rf.Workloads, r)
		}
	}
	return rf
}

// convergeInput is what deciding the turns and the requests reads.
type convergeInput struct {
	Snapshot Snapshot
	// Records are the requests to vuln-responder, by target key.
	Records map[string]state.Request
	Now     time.Time
	// Mode is the responder's mode; it decides whether a fixed version
	// asks for a bump.
	Mode string
	// Severities are the severities whose findings are followed.
	Severities     map[string]bool
	ReviewInterval time.Duration
	Location       *time.Location
	// OpenPRs are the open pull requests, by repository; Replies the pull
	// requests vuln-responder replied with, by URL.
	OpenPRs map[string][]github.PullRequest
	Replies map[string]github.PullRequest
}

// convergence is whose turn every finding waits for and what to ask.
type convergence struct {
	// Turns line up with Snapshot.Findings; a finding not followed has
	// WhoNone and no reason.
	Turns []Turn
	// Due are the targets to ask, in the order of their keys, each with
	// the findings it is to be asked about.
	Due []responder.Wanted
}

// decision is what one finding asks for.
type decision struct {
	who, reason string
	// askable: the finding goes into the target's next request, being
	// vuln-responder's to answer for.
	askable bool
	// due: the target is to be asked now because of it.
	due bool
}

// converge decides every finding's turn and the targets to ask (ADR 0017).
// It reads its input and changes nothing.
func converge(in convergeInput) convergence {
	views := map[string]ImageView{}
	for _, v := range in.Snapshot.Images {
		views[v.Ref.Name()+"@"+v.Ref.Digest] = v
	}
	review := in.ReviewInterval
	if review <= 0 {
		review = DefaultReviewInterval
	}
	out := convergence{Turns: make([]Turn, len(in.Snapshot.Findings))}
	byTarget := map[string]*responder.Wanted{}
	due := map[string]bool{}
	for i, f := range in.Snapshot.Findings {
		if !in.Severities[f.Vuln.Severity] {
			out.Turns[i] = Turn{Who: WhoNone}
			continue
		}
		view := views[f.Image.Name()+"@"+f.Image.Digest]
		target := targetOf(f, view)
		rec, hasRec := in.Records[target.Key()]
		rf := requestFinding(f, view, in.Mode)
		d := in.decide(f, rf, target, rec, hasRec, review)
		out.Turns[i] = Turn{Who: d.who, Reason: d.reason}
		if !d.askable {
			continue
		}
		w, ok := byTarget[target.Key()]
		if !ok {
			w = &responder.Wanted{Target: target}
			byTarget[target.Key()] = w
		}
		w.Findings = append(w.Findings, rf)
		if d.due && in.Now.Unix() >= rec.NextAttempt && !responder.Running(rec) {
			due[target.Key()] = true
		}
	}
	for _, k := range slices.Sorted(maps.Keys(due)) {
		w := byTarget[k]
		sort.SliceStable(w.Findings, func(i, j int) bool {
			a, b := w.Findings[i], w.Findings[j]
			if a.Image != b.Image {
				return a.Image < b.Image
			}
			if a.VulnerabilityID != b.VulnerabilityID {
				return a.VulnerabilityID < b.VulnerabilityID
			}
			return a.Package < b.Package
		})
		out.Due = append(out.Due, *w)
	}
	return out
}

// decide is one finding's turn. The rules are taken in order; the first that
// holds decides (ADR 0017).
func (in convergeInput) decide(f Finding, rf responder.Finding, target responder.Target, rec state.Request, hasRec bool, review time.Duration) decision {
	// Resolved: the annotation says so. A finding gone from production is
	// not here at all.
	if a := f.Annotation; a != nil && (a.Status == "not_affected" || a.Status == "fixed") {
		return decision{who: WhoNone, reason: "VEX " + a.Status}
	}
	switch f.Stage {
	case stage.Pending:
		return decision{who: WhoUnknown, reason: "直った版があるか、まだスキャンしていない"}
	case stage.InGit:
		return decision{who: WhoUser, reason: "版上げはマージ済み。本番への apply 待ち"}
	case stage.FixedInMain:
		return decision{who: WhoAutomation, reason: "main で直った。リリース待ち"}
	}
	branch := responder.BranchName(target, rec.Generation)
	if u := in.openOnBranch(branch); u != "" {
		return decision{who: WhoUser, reason: "PR のレビュー待ち: " + u}
	}
	p := f.Pipeline
	for _, prs := range [][]pipeline.PR{p.SourcePRs, p.ManifestPRs, p.VEXPRs} {
		for _, pr := range prs {
			if pr.State == github.StateOpen {
				return decision{who: WhoUser, reason: "PR のレビュー待ち: " + pr.URL}
			}
		}
	}
	if a := f.Annotation; a != nil && !f.VexExpired {
		return decision{who: WhoUpstream, reason: fmt.Sprintf("VEX %s（見直し %s）", a.State, orDash(a.ReviewBy))}
	}
	if !f.Fixable && (f.Stage == stage.Unfixed || f.Stage == stage.Unscannable) {
		return decision{who: WhoUpstream, reason: "修正版がまだ無い"}
	}
	if in.Mode != "fix" && f.Stage == stage.FixedInRelease {
		return decision{who: WhoUser, reason: "リリースで直った。版上げ待ち"}
	}

	// vuln-responder's to answer for, from here on.
	ask := func(reason string) decision {
		return decision{who: WhoResponder, reason: reason, askable: true, due: true}
	}
	wait := func(who, reason string) decision {
		if in.Now.Sub(time.Unix(rec.SentAt, 0)) >= review {
			return ask("見直し: 前回の依頼から " + durationText(review) + " たった")
		}
		return decision{who: who, reason: reason, askable: true}
	}
	switch {
	case hasRec && responder.Running(rec):
		return decision{who: WhoResponder, reason: "依頼中", askable: true}
	case !hasRec || rec.SentAt == 0:
		return ask("まだ頼んでいない")
	case !covered(rec, rf):
		if askedBefore(rec, rf) {
			return ask("前回の依頼の後に状況が変わった（本番の版か修正版）")
		}
		return ask("まだ頼んでいない")
	case rec.Attempts > 0:
		d := ask(fmt.Sprintf("前回の依頼が失敗（%s）。次は %s", failure(rec), time.Unix(rec.NextAttempt, 0).In(in.loc()).Format("01-02 15:04")))
		d.due = in.Now.Unix() >= rec.NextAttempt
		return d
	case f.VexExpired && f.Annotation != nil && rec.SentAt < in.expiry(f.Annotation.ReviewBy):
		return ask("VEX の見直しの期限が過ぎた")
	}
	switch rec.Outcome {
	case responder.OutcomePR:
		pr, read := in.Replies[rec.PR]
		if read && pr.State != github.StateOpen {
			return ask("前回の PR が " + pr.State + " になったが、まだ直っていない")
		}
		return decision{who: WhoUser, reason: "PR のレビュー待ち: " + rec.PR, askable: true}
	case responder.OutcomeRenovateKicked:
		if u := in.openOnBranch(rec.RenovateBranch); u != "" {
			return decision{who: WhoUser, reason: "Renovate の PR のレビュー待ち: " + u, askable: true}
		}
		if in.Now.Sub(time.Unix(rec.RepliedAt, 0)) >= renovateWait {
			return ask("Renovate の PR が " + durationText(renovateWait) + " たっても出ない（" + rec.RenovateBranch + "）")
		}
		return decision{who: WhoAutomation, reason: "Renovate の PR 待ち（" + rec.RenovateBranch + "）", askable: true}
	case responder.OutcomeWaiting:
		who := rec.Turn
		if who == "" {
			who = WhoUser
		}
		return wait(who, "vuln-responder: "+orDash(rec.Reason))
	case responder.OutcomeNotNeeded:
		return wait(WhoUser, "vuln-responder は直す必要なしと判断（PR なし）: "+orDash(rec.Reason))
	}
	// A record of v0.5 and before: asked, with no result block to read.
	return wait(WhoUser, "前回の依頼の返事に結果の塊が無い（v0.5 以前の記録）")
}

func (in convergeInput) loc() *time.Location {
	if in.Location != nil {
		return in.Location
	}
	return time.UTC
}

// expiry is when a review-by date has passed: the start of the next day in
// the tracker's time zone, in unix seconds.
func (in convergeInput) expiry(reviewBy string) int64 {
	d, err := time.ParseInLocation(time.DateOnly, reviewBy, in.loc())
	if err != nil {
		return 0
	}
	return d.AddDate(0, 0, 1).Unix()
}

// openOnBranch is the open pull request whose head is branch, in any of the
// repositories read, or "".
func (in convergeInput) openOnBranch(branch string) string {
	if branch == "" {
		return ""
	}
	for _, repo := range slices.Sorted(maps.Keys(in.OpenPRs)) {
		for _, p := range in.OpenPRs[repo] {
			if p.HeadRef == branch && p.State == github.StateOpen {
				return p.URL
			}
		}
	}
	return ""
}

// covered says whether the last request asked about the finding as it is
// now. What a record of v0.5 and before kept as asked covers the finding
// whatever its version (ADR 0017).
func covered(rec state.Request, rf responder.Finding) bool {
	if slices.Contains(rec.Sending, rf.Key()) {
		return true
	}
	return slices.ContainsFunc(rec.Asked, func(k string) bool { return findingOf(k) == findingOf(rf.Key()) })
}

// askedBefore says whether the last request asked about the finding in
// another version.
func askedBefore(rec state.Request, rf responder.Finding) bool {
	return slices.ContainsFunc(rec.Sending, func(k string) bool { return findingOf(k) == findingOf(rf.Key()) })
}

// findingOf is "<image>|<vulnerability>|<package>" of a finding key.
func findingOf(key string) string {
	parts := strings.SplitN(key, "|", 4)
	return strings.Join(parts[:min(3, len(parts))], "|")
}

func failure(rec state.Request) string {
	if rec.Reason != "" {
		return rec.State + ": " + rec.Reason
	}
	return rec.State
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func durationText(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%d 日", d/(24*time.Hour))
	}
	return d.String()
}

func cloneRequests(in map[string]state.Request) map[string]state.Request {
	out := make(map[string]state.Request, len(in))
	for k, r := range in {
		r.Asked, r.Sending = slices.Clone(r.Asked), slices.Clone(r.Sending)
		out[k] = r
	}
	return out
}

// ResponderRequests returns a copy of the requests to vuln-responder.
func (t *Tracker) ResponderRequests() map[string]state.Request {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.state == nil {
		return nil
	}
	return cloneRequests(t.state.Requests)
}

func (t *Tracker) mode() string {
	if t.Responder != nil {
		return t.Responder.Mode
	}
	return "fix"
}

func (t *Tracker) severities() map[string]bool {
	if len(t.ResponderSeverities) > 0 {
		return t.ResponderSeverities
	}
	return map[string]bool{"CRITICAL": true}
}

// convergeLocked decides with what the tracker holds. t.mu must be held.
func (t *Tracker) convergeLocked(snap Snapshot, records map[string]state.Request, now time.Time) convergence {
	return converge(convergeInput{
		Snapshot:       snap,
		Records:        records,
		Now:            now,
		Mode:           t.mode(),
		Severities:     t.severities(),
		ReviewInterval: t.ResponderReviewInterval,
		Location:       t.Location,
		OpenPRs:        t.openPRs,
		Replies:        t.replies,
	})
}

// RespondOnce looks at the running request, or else sends one request to the
// first target that is due (ADR 0009, ADR 0017). Without a responder it does
// nothing; before the repositories and registries are read, it waits.
func (t *Tracker) RespondOnce(ctx context.Context) {
	if t.Responder == nil {
		return
	}
	now := t.now()
	t.mu.Lock()
	if !t.hasSnapshot || t.state == nil || !t.snapshot.Synced {
		t.mu.Unlock()
		return
	}
	records := cloneRequests(t.state.Requests)
	key, busy := responder.Busy(records)
	var due []responder.Wanted
	if !busy {
		due = t.convergeLocked(t.snapshot, records, now).Due
	}
	t.mu.Unlock()

	changed := false
	if busy {
		changed = t.Responder.Poll(ctx, now, key, records)
	} else {
		for _, w := range due {
			k := w.Target.Key()
			gen, ok := t.branchGeneration(ctx, w.Target, records[k].Generation)
			if !ok {
				continue
			}
			rec := records[k]
			rec.Generation = gen
			records[k] = rec
			w.Branch = responder.BranchName(w.Target, gen)
			t.Responder.Send(ctx, now, w, records)
			changed = true
			break
		}
	}
	if !changed {
		return
	}
	t.mu.Lock()
	t.state.Requests = records
	t.stateDirty = true
	t.mu.Unlock()
	// A request sent must not be forgotten by a restart, or it would be
	// sent again.
	t.saveState(ctx)
}

// branchGeneration finds the branch to name for a target, starting at gen
// (契約 H, ADR 0017): a branch with an open pull request is not asked about
// (false), and one whose pull requests were all merged or closed gives way
// to the next generation. The source repository and the manifest
// repositories are looked at. A read that fails asks nothing this time.
func (t *Tracker) branchGeneration(ctx context.Context, target responder.Target, gen int) (int, bool) {
	var repos []string
	if target.Type == "source" {
		repos = append(repos, target.Repository)
	}
	for _, r := range append([]Repo{t.FleetInfra}, t.Manifests...) {
		if r.Name != "" && !slices.Contains(repos, r.Name) {
			repos = append(repos, r.Name)
		}
	}
	gen = max(gen, 1)
	for range maxGenerations {
		branch := responder.BranchName(target, gen)
		used := false
		for _, repo := range repos {
			prs, err := t.GitHub.BranchPullRequests(ctx, repo, branch)
			if err != nil {
				t.Log.Error(err, "reading the pull requests of a branch; not asking this time", "repository", repo, "branch", branch)
				if t.Metrics != nil {
					t.Metrics.SyncErrors.WithLabelValues(syncTargetPullRequests).Inc()
				}
				return 0, false
			}
			for _, p := range prs {
				if p.State == github.StateOpen {
					t.Log.Info("the target's branch has an open pull request; not asking", "target", target.Key(), "pr", p.URL)
					return 0, false
				}
				used = true
			}
		}
		if !used {
			return gen, true
		}
		gen++
	}
	t.Log.Info("every branch name tried was used; not asking", "target", target.Key(), "generation", gen)
	return 0, false
}

// digestRequests are the requests whose state changed since the last digest.
func digestRequests(records map[string]state.Request, since int64) []digest.Request {
	var out []digest.Request
	for _, k := range slices.Sorted(maps.Keys(records)) {
		r := records[k]
		if r.UpdatedAt <= since {
			continue
		}
		summary := r.Summary
		if r.Outcome != "" {
			summary = r.Outcome
			if r.Reason != "" {
				summary += ": " + r.Reason
			}
		}
		out = append(out, digest.Request{Target: r.Target, State: r.State, PR: r.PR, Summary: summary})
	}
	return out
}
