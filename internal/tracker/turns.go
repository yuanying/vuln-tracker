package tracker

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/yuanying/vuln-tracker/internal/state"
)

// turnRank orders the turns of the running versions of one image ×
// vulnerability × package: the one a machine is to move on comes first, as
// that is what the alerts are about.
var turnRank = map[string]int{WhoResponder: 0, WhoAutomation: 1, WhoUnknown: 2, WhoUser: 3, WhoUpstream: 4, WhoNone: 5}

func turnKey(image, vulnID, pkg string) string {
	return image + "|" + vulnID + "|" + pkg
}

// followTurns takes every finding's turn as decided (Who and Reason) and
// sets when it began, and the snapshot's turns, keeping when each turn began
// in the state (ADR 0017). A followed finding that is
// gone from production while no image of its name runs is not taken as
// fixed: it stays, unknown, until a scan of an image of that name shows up,
// or goneHold passes.
func followTurns(st *state.State, snap *Snapshot, now time.Time) {
	best := map[string]int{}
	for i, f := range snap.Findings {
		if f.Turn.Who == WhoNone {
			continue
		}
		k := turnKey(f.Image.Name(), f.Vuln.ID, f.Vuln.Package)
		if j, ok := best[k]; !ok || turnRank[f.Turn.Who] < turnRank[snap.Findings[j].Turn.Who] {
			best[k] = i
		}
	}
	running := map[string]bool{}
	for _, v := range snap.Images {
		running[v.Ref.Name()] = true
	}

	for k, i := range best {
		t := snap.Findings[i].Turn
		prev, ok := st.Turns[k]
		since := now.Unix()
		if ok && prev.Who == t.Who && prev.Gone == 0 {
			since = prev.Since
		}
		st.Turns[k] = state.Turn{Who: t.Who, Reason: t.Reason, Since: since}
	}
	for k, prev := range st.Turns {
		if _, ok := best[k]; ok {
			continue
		}
		image, _, _ := strings.Cut(k, "|")
		switch {
		case running[image]:
			// A new scan of the image no longer has it: fixed.
			delete(st.Turns, k)
		case prev.Gone == 0:
			st.Turns[k] = state.Turn{Who: WhoUnknown, Reason: "本番の image が替わり、新しい image のスキャンがまだ無い", Since: now.Unix(), Gone: now.Unix()}
		case now.Sub(time.Unix(prev.Gone, 0)) > goneHold:
			delete(st.Turns, k)
		}
	}

	for i, f := range snap.Findings {
		t := f.Turn
		t.Since = time.Time{}
		if t.Who != WhoNone {
			if prev, ok := st.Turns[turnKey(f.Image.Name(), f.Vuln.ID, f.Vuln.Package)]; ok && prev.Who == t.Who {
				t.Since = time.Unix(prev.Since, 0)
			} else {
				t.Since = now
			}
		}
		snap.Findings[i].Turn = t
	}
	snap.Turns = turnsOf(st)
}

// keepTurns sets the turns from the state alone, as they were last decided:
// before the repositories and registries are read, deciding again would
// take every finding for unknown.
func keepTurns(st *state.State, snap *Snapshot, severities map[string]bool) {
	for i, f := range snap.Findings {
		t := Turn{Who: WhoNone}
		if severities[f.Vuln.Severity] {
			t.Who = WhoUnknown
			if prev, ok := st.Turns[turnKey(f.Image.Name(), f.Vuln.ID, f.Vuln.Package)]; ok {
				t = Turn{Who: prev.Who, Reason: prev.Reason, Since: time.Unix(prev.Since, 0)}
			}
		}
		snap.Findings[i].Turn = t
	}
	snap.Turns = turnsOf(st)
}

func turnsOf(st *state.State) []FindingTurn {
	out := make([]FindingTurn, 0, len(st.Turns))
	for _, k := range slices.Sorted(maps.Keys(st.Turns)) {
		t := st.Turns[k]
		parts := strings.SplitN(k, "|", 3)
		if len(parts) != 3 {
			continue
		}
		out = append(out, FindingTurn{
			Image: parts[0], VulnerabilityID: parts[1], Package: parts[2],
			Turn: Turn{Who: t.Who, Reason: t.Reason, Since: time.Unix(t.Since, 0)},
		})
	}
	return out
}
