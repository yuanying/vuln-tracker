// Package state is what the tracker has to remember across restarts (ADR
// 0006): when each vulnerability was first seen in each image, and what the
// last weekly digest saw, so the next one can say what changed.
package state

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// forgetAfter is how long a vulnerability has to be gone from production
// before its first-seen time is dropped (ADR 0005). Shorter gaps — a report
// being retaken, a version rolled back for a day — do not make it new again.
const forgetAfter = 30 * 24 * time.Hour

// Seen is when an image × vulnerability pair was first and last seen, in unix
// seconds.
type Seen struct {
	First int64 `json:"f"`
	Last  int64 `json:"l"`
}

// Entry is one finding as the last digest saw it.
type Entry struct {
	Stage    string `json:"s"`
	VexState string `json:"v"`
}

// Digest is what the last weekly digest saw.
type Digest struct {
	// SentAt is when it was sent, in unix seconds; 0 if never.
	SentAt int64 `json:"sentAt"`
	// Findings is keyed by finding key.
	Findings map[string]Entry `json:"findings"`
}

// Request is what was last asked of vuln-responder for one target, and how
// it went (ADR 0009, ADR 0017). Nothing in it says "never ask again": what
// to ask is decided afresh from the findings every time.
type Request struct {
	// TargetType is "source" or "image".
	TargetType string `json:"type"`
	// Target is the source repository or the image name.
	Target string `json:"target"`
	// ContextID is the context vuln-responder numbered for the target.
	ContextID string `json:"contextId,omitempty"`
	// AttemptID identifies the last attempt, saved before it is sent and
	// sent as the A2A messageId (ADR 0017).
	AttemptID string `json:"attemptId,omitempty"`
	// TaskID is the last task sent.
	TaskID string `json:"taskId,omitempty"`
	// State is the task's state, or the tracker's own "sending" (saved,
	// being sent), "unsure" (may have been delivered), "error" (refused)
	// or "timeout".
	State string `json:"state,omitempty"`
	// Asked are the finding keys records of v0.5 and before kept as asked
	// for good. They are read as the findings of the last request
	// ("<image>|<vulnerability>|<package>" and more) until the next one is
	// sent, which clears them (ADR 0017).
	Asked []string `json:"asked,omitempty"`
	// Sending are the finding keys of the last request
	// (responder.Finding.Key): a finding whose key is not here has changed
	// since.
	Sending []string `json:"sending,omitempty"`
	// Branch is the branch the last request named (契約 H), and Generation
	// its generation: 0 and 1 are the bare name, 2 and on add "-<n>".
	Branch     string `json:"branch,omitempty"`
	Generation int    `json:"generation,omitempty"`
	// PR is the pull request the reply named, if any.
	PR string `json:"pr,omitempty"`
	// Summary is the first line of the reply.
	Summary string `json:"summary,omitempty"`
	// Outcome, Turn, Reason and RenovateBranch are the reply's result block
	// (契約 H). An Outcome of "failed" is also what an unreadable reply is
	// recorded as. Empty: no answer yet, or a record of v0.5 and before.
	Outcome        string `json:"outcome,omitempty"`
	Turn           string `json:"turn,omitempty"`
	Reason         string `json:"reason,omitempty"`
	RenovateBranch string `json:"renovateBranch,omitempty"`
	// RepliedAt is when the result block was read, in unix seconds.
	RepliedAt int64 `json:"repliedAt,omitempty"`
	// Attempts counts the failures in a row; NextAttempt is when to try
	// again, in unix seconds.
	Attempts    int   `json:"attempts,omitempty"`
	NextAttempt int64 `json:"next,omitempty"`
	// BranchFailures counts the failed reads of the branch's pull requests
	// in a row; BranchNext is when the branch may be read again, in unix
	// seconds, and BranchReason why it waits (ADR 0017).
	BranchFailures int    `json:"branchFailures,omitempty"`
	BranchNext     int64  `json:"branchNext,omitempty"`
	BranchReason   string `json:"branchReason,omitempty"`
	// SentAt is when the last request was sent, and UpdatedAt when the state
	// last changed, in unix seconds.
	SentAt    int64 `json:"sentAt,omitempty"`
	UpdatedAt int64 `json:"updatedAt,omitempty"`
}

// Turn is whose move a finding waits for, and since when (ADR 0017).
type Turn struct {
	Who    string `json:"w"`
	Reason string `json:"r,omitempty"`
	// Since is when Who last changed, in unix seconds.
	Since int64 `json:"s"`
	// Gone is when the finding went missing from production with no new
	// scan of its image to say it is fixed, in unix seconds; 0 while it
	// is there.
	Gone int64 `json:"g,omitempty"`
}

// State is everything kept in the ConfigMap.
type State struct {
	// Initialized is false until the first observation. That first one is
	// the tracker being installed, and what it sees is not new.
	Initialized bool            `json:"initialized"`
	Seen        map[string]Seen `json:"seen"`
	Digest      Digest          `json:"digest"`
	// Requests are keyed by target key.
	Requests map[string]Request `json:"requests,omitempty"`
	// Turns are keyed by "<image>|<vulnerability>|<package>", for the
	// findings whose turn is followed (ADR 0017).
	Turns map[string]Turn `json:"turns,omitempty"`
}

// New returns an empty state.
func New() *State {
	return &State{Seen: map[string]Seen{}, Digest: Digest{Findings: map[string]Entry{}}, Requests: map[string]Request{}, Turns: map[string]Turn{}}
}

// Observe records the image × vulnerability keys present in production now,
// and forgets keys that have been gone for too long.
func (s *State) Observe(now time.Time, keys []string) {
	ts := now.Unix()
	first := ts
	if !s.Initialized {
		first = 0
		s.Initialized = true
	}
	for _, k := range keys {
		seen, ok := s.Seen[k]
		if !ok {
			seen.First = first
		}
		seen.Last = ts
		s.Seen[k] = seen
	}
	cutoff := now.Add(-forgetAfter).Unix()
	for k, seen := range s.Seen {
		if seen.Last < cutoff {
			delete(s.Seen, k)
		}
	}
}

// FirstSeen returns when a key was first seen, in unix seconds, or -1 if it is
// not known.
func (s *State) FirstSeen(key string) int64 {
	seen, ok := s.Seen[key]
	if !ok {
		return -1
	}
	return seen.First
}

// Encode writes the state as gzipped JSON.
func Encode(s *State) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(s); err != nil {
		return nil, fmt.Errorf("encoding state: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("compressing state: %w", err)
	}
	return buf.Bytes(), nil
}

// Decode reads what Encode wrote.
func Decode(b []byte) (*State, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("decompressing state: %w", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, 64<<20))
	if err != nil {
		return nil, fmt.Errorf("decompressing state: %w", err)
	}
	s := New()
	if err := json.Unmarshal(raw, s); err != nil {
		return nil, fmt.Errorf("decoding state: %w", err)
	}
	if s.Seen == nil {
		s.Seen = map[string]Seen{}
	}
	if s.Digest.Findings == nil {
		s.Digest.Findings = map[string]Entry{}
	}
	if s.Requests == nil {
		s.Requests = map[string]Request{}
	}
	if s.Turns == nil {
		s.Turns = map[string]Turn{}
	}
	return s, nil
}
