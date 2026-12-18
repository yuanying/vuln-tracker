package state

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

var t0 = time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)

// The first observation after an empty state is the tracker being installed:
// what is already there is not new (ADR 0005).
func TestFirstObservationIsNotNew(t *testing.T) {
	s := New()
	s.Observe(t0, []string{"a|CVE-1", "b|CVE-2"})
	if got := s.FirstSeen("a|CVE-1"); got != 0 {
		t.Errorf("FirstSeen = %d, want 0", got)
	}
	s.Observe(t0.Add(time.Hour), []string{"a|CVE-1", "b|CVE-2", "c|CVE-3"})
	if got := s.FirstSeen("a|CVE-1"); got != 0 {
		t.Errorf("FirstSeen(a) moved to %d", got)
	}
	if got, want := s.FirstSeen("c|CVE-3"), t0.Add(time.Hour).Unix(); got != want {
		t.Errorf("FirstSeen(c) = %d, want %d", got, want)
	}
}

func TestForgetAfterThirtyDays(t *testing.T) {
	s := New()
	s.Observe(t0, nil)
	s.Observe(t0, []string{"a|CVE-1"})
	// Gone for 29 days, then back: still the old first-seen.
	s.Observe(t0.Add(29*24*time.Hour), nil)
	s.Observe(t0.Add(29*24*time.Hour+time.Minute), []string{"a|CVE-1"})
	if got := s.FirstSeen("a|CVE-1"); got != t0.Unix() {
		t.Errorf("FirstSeen = %d, want %d", got, t0.Unix())
	}
	// Gone for 31 days: forgotten, so new again when it returns.
	later := t0.Add(29*24*time.Hour + time.Minute + 31*24*time.Hour)
	s.Observe(later, nil)
	s.Observe(later.Add(time.Minute), []string{"a|CVE-1"})
	if got := s.FirstSeen("a|CVE-1"); got != later.Add(time.Minute).Unix() {
		t.Errorf("FirstSeen = %d, want %d", got, later.Add(time.Minute).Unix())
	}
}

func TestUnknownKey(t *testing.T) {
	if got := New().FirstSeen("x"); got != -1 {
		t.Errorf("FirstSeen of an unknown key = %d, want -1", got)
	}
}

func TestEncodeDecode(t *testing.T) {
	s := New()
	s.Observe(t0, []string{"a|CVE-1"})
	s.Digest = Digest{SentAt: t0.Unix(), Findings: map[string]Entry{"k": {Stage: "unfixed", VexState: "none"}}}
	b, err := Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Initialized || got.FirstSeen("a|CVE-1") != 0 || got.Digest.SentAt != t0.Unix() || got.Digest.Findings["k"].Stage != "unfixed" {
		t.Errorf("round trip lost something: %+v", got)
	}
	if _, err := Decode([]byte("not gzip")); err == nil {
		t.Error("Decode of garbage succeeded")
	}
}

// The requests to vuln-responder survive a restart (ADR 0009).
func TestEncodeDecodeRequests(t *testing.T) {
	s := New()
	s.Requests["source:yuanying/hshelf"] = Request{
		TargetType: "source", Target: "yuanying/hshelf", ContextID: "ctx-1", TaskID: "task-1", State: "working",
		Asked: []string{"a|CVE-1|json"}, Sending: []string{"a|CVE-1|json", "a|CVE-2|json"},
		PR: "https://github.com/yuanying/fleet-infra/pull/1", Summary: "s", Attempts: 2, NextAttempt: 5, SentAt: 3, UpdatedAt: 4,
	}
	b, err := Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Requests, s.Requests) {
		t.Errorf("round trip: %+v", got.Requests)
	}
	// A state written before requests existed decodes with none.
	old := New()
	old.Requests = nil
	b, _ = Encode(old)
	if got, _ := Decode(b); got.Requests == nil {
		t.Error("Requests is nil after decoding an older state")
	}
}

func TestDecodeGarbage(t *testing.T) {
	if _, err := Decode([]byte("not gzip")); err == nil {
		t.Error("Decode of garbage succeeded")
	}
}

func scheme() *runtime.Scheme {
	sch := runtime.NewScheme()
	_ = corev1.AddToScheme(sch)
	return sch
}

func newClient(objs ...client.Object) client.Client {
	return fake.NewClientBuilder().WithScheme(scheme()).WithObjects(objs...).Build()
}

func TestConfigMapStore(t *testing.T) {
	ctx := context.Background()
	c := newClient()
	st := &ConfigMapStore{Client: c, Namespace: "vuln-tracker", Name: "vuln-tracker-state"}

	s, err := st.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s.Initialized {
		t.Error("a missing ConfigMap should load as an empty state")
	}
	s.Observe(t0, []string{"a|CVE-1"})
	if err := st.Save(ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Observe(t0.Add(time.Hour), []string{"a|CVE-1", "b|CVE-2"})
	if err := st.Save(ctx, s); err != nil {
		t.Fatal(err)
	}

	var cm corev1.ConfigMap
	if err := c.Get(ctx, client.ObjectKey{Namespace: "vuln-tracker", Name: "vuln-tracker-state"}, &cm); err != nil {
		t.Fatal(err)
	}
	if _, ok := cm.BinaryData[DataKey]; !ok {
		t.Errorf("ConfigMap has no %s: %v", DataKey, cm.BinaryData)
	}
	again, err := (&ConfigMapStore{Client: c, Namespace: "vuln-tracker", Name: "vuln-tracker-state"}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again.FirstSeen("b|CVE-2") != t0.Add(time.Hour).Unix() {
		t.Errorf("reloaded state lost b: %+v", again)
	}
}

// A ConfigMap someone broke by hand is started over rather than wedging the
// tracker; what was in it is lost, which ADR 0006 already accepts for a
// deleted ConfigMap.
func TestConfigMapStoreCorrupt(t *testing.T) {
	c := newClient(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "st"},
		BinaryData: map[string][]byte{DataKey: []byte("garbage")},
	})
	st := &ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}
	s, err := st.Load(context.Background())
	if err == nil {
		t.Error("Load of a corrupt ConfigMap reported no error")
	}
	if s == nil || s.Initialized {
		t.Errorf("Load should still hand back an empty state, got %+v", s)
	}
	if err := st.Save(context.Background(), New()); err != nil {
		t.Errorf("Save over a corrupt ConfigMap: %v", err)
	}
}

// An update the API server made but whose answer was lost does not leave the
// store with an old resourceVersion, refused for good (ADR 0017).
func TestConfigMapStoreRecoversFromALostUpdateAnswer(t *testing.T) {
	ctx := context.Background()
	lose := false
	c := fake.NewClientBuilder().WithScheme(scheme()).WithInterceptorFuncs(interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if err := c.Update(ctx, obj, opts...); err != nil {
				return err
			}
			if lose {
				lose = false
				return errors.New("context deadline exceeded")
			}
			return nil
		},
	}).Build()
	st := &ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}
	s := New()
	if err := st.Save(ctx, s); err != nil {
		t.Fatal(err)
	}
	s.Observe(t0, []string{"a|CVE-1"})
	lose = true
	_ = st.Save(ctx, s) // made, but answered with an error
	s.Observe(t0.Add(time.Hour), []string{"a|CVE-1", "b|CVE-2"})
	if err := st.Save(ctx, s); err != nil {
		t.Fatalf("the save after a lost answer: %v", err)
	}
	got, err := (&ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}).Load(ctx)
	if err != nil || got.FirstSeen("b|CVE-2") == 0 {
		t.Errorf("the last save is not in the ConfigMap: %+v, %v", got, err)
	}
}

// A state someone else wrote is not overwritten with this tracker's, even
// when its resourceVersion can be read (ADR 0017).
func TestConfigMapStoreDoesNotOverwriteAnotherWriter(t *testing.T) {
	ctx := context.Background()
	c := newClient()
	st := &ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}
	if err := st.Save(ctx, New()); err != nil {
		t.Fatal(err)
	}
	other := New()
	other.Observe(t0, []string{"other|CVE-9"})
	if err := (&ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}).saveAfterLoad(ctx, other); err != nil {
		t.Fatal(err)
	}
	mine := New()
	mine.Observe(t0, []string{"a|CVE-1"})
	if err := st.Save(ctx, mine); err == nil {
		t.Error("overwrote a state another writer saved")
	}
	got, _ := (&ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}).Load(ctx)
	if _, ok := got.Seen["other|CVE-9"]; !ok {
		t.Errorf("the other writer's state was lost: %+v", got)
	}
}

func (s *ConfigMapStore) saveAfterLoad(ctx context.Context, st *State) error {
	if _, err := s.Load(ctx); err != nil {
		return err
	}
	return s.Save(ctx, st)
}

// A write whose result was lost is not forgotten while the API server cannot
// be reached: once it can, saving goes on (ADR 0017). Without that, the lost
// write looked like another writer's, and nothing was saved again.
func TestConfigMapStoreRecoversAfterAnOutage(t *testing.T) {
	ctx := context.Background()
	var applyThenFail, down bool
	c := fake.NewClientBuilder().WithScheme(scheme()).WithInterceptorFuncs(interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if down {
				return errors.New("connection refused")
			}
			if err := c.Update(ctx, obj, opts...); err != nil {
				return err
			}
			if applyThenFail {
				applyThenFail, down = false, true
				return errors.New("context deadline exceeded")
			}
			return nil
		},
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if down {
				return errors.New("connection refused")
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}).Build()
	st := &ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}
	s := New()
	if err := st.Save(ctx, s); err != nil { // A
		t.Fatal(err)
	}
	s.Observe(t0, []string{"a|CVE-1"})
	applyThenFail = true
	if err := st.Save(ctx, s); err == nil { // B: made, but the answer and the read back are lost
		t.Fatal("B reported saved")
	}
	for i := range 8 { // C, while the API server cannot be reached
		s.Observe(t0.Add(time.Duration(i+1)*time.Minute), []string{"a|CVE-1", "c|CVE-3"})
		if err := st.Save(ctx, s); err == nil {
			t.Fatal("saved while down")
		}
	}
	down = false
	if err := st.Save(ctx, s); err != nil {
		t.Fatalf("saving after the outage: %v", err)
	}
	got, _ := (&ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}).Load(ctx)
	if _, ok := got.Seen["c|CVE-3"]; !ok {
		t.Errorf("C is not in the ConfigMap: %+v", got)
	}
}

// A write that timed out, was not there when read back, and was made later
// is still known for this tracker's own: saving goes on (ADR 0017).
func TestConfigMapStoreKnowsAWriteMadeLate(t *testing.T) {
	ctx := context.Background()
	timeouts := 0
	var late client.Object
	c := fake.NewClientBuilder().WithScheme(scheme()).WithInterceptorFuncs(interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if timeouts > 0 {
				timeouts--
				if late == nil {
					late = obj.DeepCopyObject().(client.Object)
				}
				return errors.New("context deadline exceeded")
			}
			return c.Update(ctx, obj, opts...)
		},
	}).Build()
	st := &ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}
	s := New()
	if err := st.Save(ctx, s); err != nil { // A
		t.Fatal(err)
	}
	s.Observe(t0, []string{"a|CVE-1"})
	timeouts = 2
	if err := st.Save(ctx, s); err == nil { // B times out; read back, A is there
		t.Fatal("B reported saved")
	}
	if err := c.Update(ctx, late); err != nil { // B is made late
		t.Fatal(err)
	}
	s.Observe(t0.Add(time.Hour), []string{"a|CVE-1", "c|CVE-3"})
	if err := st.Save(ctx, s); err != nil { // C
		t.Fatalf("saving after B was made late: %v", err)
	}
	got, _ := (&ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}).Load(ctx)
	if _, ok := got.Seen["c|CVE-3"]; !ok {
		t.Errorf("C is not in the ConfigMap: %+v", got)
	}
}

// forbiddingClient refuses every Update with 403 while forbid is set.
func forbiddingClient(forbid *bool) client.Client {
	return fake.NewClientBuilder().WithScheme(scheme()).WithInterceptorFuncs(interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if *forbid {
				return apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, obj.GetName(), errors.New("RBAC"))
			}
			return c.Update(ctx, obj, opts...)
		},
	}).Build()
}

// Writes the API server refused are not kept as maybe made: a long refusal
// does not pile up states in memory (ADR 0017).
func TestConfigMapStoreKeepsNothingOfRefusedWrites(t *testing.T) {
	ctx := context.Background()
	forbid := false
	st := &ConfigMapStore{Client: forbiddingClient(&forbid), Namespace: "ns", Name: "st"}
	s := New()
	if err := st.Save(ctx, s); err != nil {
		t.Fatal(err)
	}
	forbid = true
	for i := range 30 {
		s.Observe(t0.Add(time.Duration(i)*time.Minute), []string{fmt.Sprintf("a|CVE-%d", i)})
		_ = st.Save(ctx, s)
	}
	if n := len(st.unsure); n != 0 {
		t.Errorf("kept %d refused writes", n)
	}
}

// Saving goes on once the API server stops refusing it.
func TestConfigMapStoreSavesAfterRefusals(t *testing.T) {
	ctx := context.Background()
	forbid := false
	c := forbiddingClient(&forbid)
	st := &ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}
	s := New()
	if err := st.Save(ctx, s); err != nil {
		t.Fatal(err)
	}
	forbid = true
	for i := range 5 {
		s.Observe(t0.Add(time.Duration(i)*time.Minute), []string{"a|CVE-1"})
		if err := st.Save(ctx, s); err == nil {
			t.Fatal("a refused save reported saved")
		}
	}
	forbid = false
	s.Observe(t0.Add(time.Hour), []string{"a|CVE-1", "b|CVE-2"})
	if err := st.Save(ctx, s); err != nil {
		t.Fatalf("saving after the refusals: %v", err)
	}
	got, _ := (&ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}).Load(ctx)
	if _, ok := got.Seen["b|CVE-2"]; !ok {
		t.Errorf("the last save is not in the ConfigMap: %+v", got)
	}
}
