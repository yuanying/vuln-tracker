package state

import (
	"bytes"
	"context"
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// DataKey is the binaryData key the state is kept under.
const DataKey = "state.json.gz"

// ConfigMapStore keeps the state in one ConfigMap in the tracker's namespace.
// The tracker creates it; the manifests do not ship it, since only the
// tracker writes what is in it.
//
// Client should read straight from the API server: the tracker's RBAC names
// this one ConfigMap, which a cache-backed list could not be granted.
type ConfigMapStore struct {
	Client    client.Client
	Namespace string
	Name      string

	resourceVersion string
	exists          bool
	// ours are the contents this store read or wrote, or tried to write
	// without learning whether it did: the last read or confirmed one,
	// and those sent since. A ConfigMap that holds one of them was last
	// written by this tracker.
	ours [][]byte
}

// maxOurs bounds the contents remembered as this store's own.
const maxOurs = 8

// Load reads the state. A missing ConfigMap is an empty state. A ConfigMap
// that cannot be decoded is reported, and an empty state is handed back too,
// so the tracker starts over instead of stopping; the next Save replaces it.
func (s *ConfigMapStore) Load(ctx context.Context) (*State, error) {
	var cm corev1.ConfigMap
	err := s.Client.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: s.Name}, &cm)
	if apierrors.IsNotFound(err) {
		s.exists = false
		return New(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading ConfigMap %s/%s: %w", s.Namespace, s.Name, err)
	}
	s.exists, s.resourceVersion = true, cm.ResourceVersion
	b, ok := cm.BinaryData[DataKey]
	s.ours = [][]byte{b}
	if !ok {
		return New(), nil
	}
	st, err := Decode(b)
	if err != nil {
		return New(), fmt.Errorf("ConfigMap %s/%s: %w", s.Namespace, s.Name, err)
	}
	return st, nil
}

// Save writes the state. Updates carry the resourceVersion last read or
// written, so a second writer — which the single replica and the Recreate
// strategy should rule out — is refused rather than overwritten.
//
// When a write fails, it may still have been made: the answer can be lost
// after the API server took it. So the ConfigMap is read back (ADR 0017):
// if it holds what was being written, the save is done; if it holds
// something this store wrote before, its resourceVersion is taken and the
// write is tried once more; if it holds anything else, someone else wrote
// it, and the save fails without overwriting it.
func (s *ConfigMapStore) Save(ctx context.Context, st *State) error {
	b, err := Encode(st)
	if err != nil {
		return err
	}
	s.remember(b)
	err = s.write(ctx, b)
	if err == nil {
		return nil
	}
	retry, rerr := s.reconcile(ctx, b)
	if rerr != nil {
		return fmt.Errorf("%w; reading it back: %w", err, rerr)
	}
	if !retry {
		return nil
	}
	return s.write(ctx, b)
}

func (s *ConfigMapStore) write(ctx context.Context, b []byte) error {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: s.Namespace,
			Name:      s.Name,
			Labels:    map[string]string{"app.kubernetes.io/name": "vuln-tracker"},
		},
		BinaryData: map[string][]byte{DataKey: b},
	}
	if !s.exists {
		if err := s.Client.Create(ctx, cm); err != nil {
			return fmt.Errorf("creating ConfigMap %s/%s: %w", s.Namespace, s.Name, err)
		}
	} else {
		cm.ResourceVersion = s.resourceVersion
		if err := s.Client.Update(ctx, cm); err != nil {
			return fmt.Errorf("updating ConfigMap %s/%s: %w", s.Namespace, s.Name, err)
		}
	}
	s.exists, s.resourceVersion = true, cm.ResourceVersion
	s.ours = [][]byte{b}
	return nil
}

// reconcile reads the ConfigMap back after a failed write of b, and tells
// whether to write b again.
func (s *ConfigMapStore) reconcile(ctx context.Context, b []byte) (bool, error) {
	var cm corev1.ConfigMap
	err := s.Client.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: s.Name}, &cm)
	if apierrors.IsNotFound(err) {
		s.exists = false
		return true, nil
	}
	if err != nil {
		return false, err
	}
	got := cm.BinaryData[DataKey]
	switch {
	case bytes.Equal(got, b):
		s.exists, s.resourceVersion = true, cm.ResourceVersion
		s.ours = [][]byte{b}
		return false, nil
	case slices.ContainsFunc(s.ours, func(o []byte) bool { return bytes.Equal(o, got) }):
		s.exists, s.resourceVersion = true, cm.ResourceVersion
		return true, nil
	}
	return false, fmt.Errorf("ConfigMap %s/%s holds a state this tracker did not write (resourceVersion %s); not overwriting it", s.Namespace, s.Name, cm.ResourceVersion)
}

// remember keeps b as a content this store may have written.
func (s *ConfigMapStore) remember(b []byte) {
	s.ours = append(s.ours, b)
	if len(s.ours) > maxOurs {
		s.ours = append(s.ours[:1], s.ours[len(s.ours)-maxOurs+1:]...)
	}
}
