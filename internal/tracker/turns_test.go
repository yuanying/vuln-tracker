package tracker

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/yuanying/vuln-tracker/internal/stage"
	"github.com/yuanying/vuln-tracker/internal/state"
)

// The time a turn began survives evaluations while the same party holds it,
// so an alert can tell a finding stuck with vuln-responder (ADR 0017).
func TestTurnSinceIsKeptWhileTheTurnStays(t *testing.T) {
	st := state.New()
	snap := Snapshot{Findings: []Finding{critical(longhornRef, "CVE-1", stage.FixedUpstream)}, Images: responderViews()}

	snap.Findings[0].Turn = Turn{Who: WhoResponder, Reason: "まだ頼んでいない"}
	followTurns(st, &snap, now)
	snap.Findings[0].Turn = Turn{Who: WhoResponder, Reason: "依頼中"}
	followTurns(st, &snap, now.Add(time.Hour))
	if got := snap.Findings[0].Turn; got.Who != WhoResponder || !got.Since.Equal(now) || got.Reason != "依頼中" {
		t.Errorf("turn = %+v, want responder since %v", got, now)
	}
	snap.Findings[0].Turn = Turn{Who: WhoUser, Reason: "PR"}
	followTurns(st, &snap, now.Add(2*time.Hour))
	if got := snap.Turns[0]; got.Who != WhoUser || !got.Since.Equal(now.Add(2*time.Hour)) {
		t.Errorf("turn = %+v, want user since the change", got)
	}
}

// A finding gone with its image while nothing of that name runs is not taken
// as fixed: it is unknown until a scan of the image's new version shows up
// (ADR 0017).
func TestGoneFindingIsUnknownUntilANewScan(t *testing.T) {
	st := state.New()
	snap := Snapshot{Findings: []Finding{critical(longhornRef, "CVE-1", stage.FixedUpstream)}, Images: responderViews()}
	snap.Findings[0].Turn = Turn{Who: WhoUser}
	followTurns(st, &snap, now)

	// The old version stopped; the new one has no report yet.
	gone := Snapshot{Images: responderViews()[:1]}
	followTurns(st, &gone, now.Add(time.Minute))
	if len(gone.Turns) != 1 || gone.Turns[0].Who != WhoUnknown {
		t.Fatalf("turns = %+v, want the finding unknown", gone.Turns)
	}

	// The new version's report is in, without the finding.
	scanned := Snapshot{Images: responderViews()}
	scanned.Images[1].Ref.Digest = "sha256:ef"
	followTurns(st, &scanned, now.Add(2*time.Minute))
	if len(scanned.Turns) != 0 {
		t.Errorf("turns = %+v, want none once the new version is scanned", scanned.Turns)
	}
}

func TestCollectorTurns(t *testing.T) {
	since := now.Add(-time.Hour)
	c := &Collector{Snapshot: func() (Snapshot, bool) {
		return Snapshot{Turns: []FindingTurn{
			{Image: "index.docker.io/longhornio/longhorn-engine", VulnerabilityID: "CVE-1", Package: "libexpat1", Turn: Turn{Who: WhoResponder, Since: since}},
		}}, true
	}}
	want := fmt.Sprintf(`
# HELP vuln_tracker_finding_turn Whose move a followed finding that is not resolved waits for (responder, user, upstream, automation or unknown), by image, vulnerability and package. Always 1.
# TYPE vuln_tracker_finding_turn gauge
vuln_tracker_finding_turn{image="index.docker.io/longhornio/longhorn-engine",package="libexpat1",vulnerability_id="CVE-1",who="responder"} 1
# HELP vuln_tracker_finding_turn_since_timestamp_seconds When the turn of a followed finding that is not resolved last changed hands (unix seconds).
# TYPE vuln_tracker_finding_turn_since_timestamp_seconds gauge
vuln_tracker_finding_turn_since_timestamp_seconds{image="index.docker.io/longhornio/longhorn-engine",package="libexpat1",vulnerability_id="CVE-1",who="responder"} %v
`, float64(since.Unix()))
	if err := testutil.CollectAndCompare(c, strings.NewReader(want), "vuln_tracker_finding_turn", "vuln_tracker_finding_turn_since_timestamp_seconds"); err != nil {
		t.Error(err)
	}
}
