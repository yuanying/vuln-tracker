package tracker

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/yuanying/vuln-tracker/internal/responder"
	"github.com/yuanying/vuln-tracker/internal/stage"
	"github.com/yuanying/vuln-tracker/internal/state"
)

// answeringA2A answers every message with a finished task.
type answeringA2A struct{ sent int }

func (a *answeringA2A) Send(context.Context, responder.Message) (responder.Task, error) {
	a.sent++
	return responder.Task{ID: "task-1", ContextID: "ctx-1", State: "completed",
		Texts: []string{"見ている\n" + responder.ResultHeader + "\noutcome: waiting"}}, nil
}

func (a *answeringA2A) Get(context.Context, string) (responder.Task, error) {
	return responder.Task{}, nil
}

// A save that read the state before a request was sent does not write over
// the saved request: after a restart the request would be sent again (ADR
// 0017). The ConfigMap is written through the real store.
func TestAnOlderSaveDoesNotOverwriteASentRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		sch := runtime.NewScheme()
		_ = corev1.AddToScheme(sch)
		var (
			mu      sync.Mutex
			hold    bool
			entered = make(chan struct{})
			release = make(chan struct{})
		)
		c := fake.NewClientBuilder().WithScheme(sch).WithInterceptorFuncs(interceptor.Funcs{
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				mu.Lock()
				h := hold
				hold = false
				mu.Unlock()
				if h {
					close(entered)
					<-release
				}
				return c.Update(ctx, obj, opts...)
			},
		}).Build()
		store := &state.ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}
		a2a := &answeringA2A{}
		tr := &Tracker{
			Store:     store,
			GitHub:    &fakeRepos{},
			Responder: &responder.Requester{Client: a2a, Mode: "fix", TaskTimeout: time.Hour, Log: logr.Discard()},
			Metrics:   NewMetrics(prometheus.NewRegistry()),
			Log:       logr.Discard(),
			Now:       func() time.Time { return now },
			Config:    Config{FleetInfra: Repo{Name: "yuanying/fleet-infra", Branch: "main"}, DetailSeverities: map[string]bool{"CRITICAL": true}},
		}
		if err := tr.LoadState(ctx); err != nil {
			t.Fatal(err)
		}
		tr.mu.Lock()
		tr.stateEdits++
		tr.mu.Unlock()
		if err := tr.saveState(ctx); err != nil { // the ConfigMap now exists
			t.Fatal(err)
		}
		setSnapshot(tr, critical(longhornRef, "CVE-1", stage.FixedUpstream))

		// The evaluation saves, and its write is held at the API server.
		tr.mu.Lock()
		tr.state.Observe(now, []string{"x|CVE-1"})
		tr.stateEdits++
		hold = true
		tr.mu.Unlock()
		var wg sync.WaitGroup
		wg.Go(func() { _ = tr.saveState(ctx) })
		<-entered
		// Meanwhile a request is due.
		wg.Go(func() { tr.RespondOnce(ctx) })
		synctest.Wait()
		close(release)
		wg.Wait()

		saved, err := (&state.ConfigMapStore{Client: c, Namespace: "ns", Name: "st"}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if a2a.sent != 1 {
			t.Fatalf("sent %d requests", a2a.sent)
		}
		if rec := saved.Requests[longhornKey]; rec.TaskID != "task-1" {
			t.Errorf("the sent request is not in the ConfigMap: %+v", rec)
		}
	})
}
