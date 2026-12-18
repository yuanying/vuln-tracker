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
	// confirmed is the content last read, or last known written.
	confirmed []byte
	// unsure are the writes whose result is not known (ADR 0017). Each
	// is kept until the ConfigMap is read holding it (it was made), or
	// holding something else at a resourceVersion other than the one it
	// was based on (it can no longer be made). Reading the version it
	// was based on settles nothing: it may still be made late.
	unsure []write
}

// write is one Create or Update: its content, and the resourceVersion it
// was based on ("" for a Create).
type write struct {
	content []byte
	base    string
}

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
	s.confirmed, s.unsure = b, nil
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
// after the API server took it. So the ConfigMap is read back (ADR 0017),
// before anything else is written: if it holds what was being written, that
// save is done; if it holds what this store last knew, or what it may have
// written since, its resourceVersion is taken and writing goes on; if it
// holds anything else, someone else wrote it, and nothing is written over
// it. Until it can be read back, Save fails without writing.
func (s *ConfigMapStore) Save(ctx context.Context, st *State) error {
	b, err := Encode(st)
	if err != nil {
		return err
	}
	if len(s.unsure) > 0 {
		done, err := s.readBack(ctx, b)
		if err != nil || done {
			return err
		}
	}
	for range 2 {
		werr := s.write(ctx, b)
		if werr == nil {
			return nil
		}
		base := ""
		if s.exists {
			base = s.resourceVersion
		}
		s.unsure = append(s.unsure, write{content: b, base: base})
		done, err := s.readBack(ctx, b)
		if err != nil {
			return fmt.Errorf("%w; reading it back: %w", werr, err)
		}
		if done {
			return nil
		}
	}
	return fmt.Errorf("ConfigMap %s/%s: still not written after reading it back", s.Namespace, s.Name)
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
	s.confirmed, s.unsure = b, nil
	return nil
}

// readBack reads the ConfigMap while the result of a write is not known,
// and tells whether it already holds b. A ConfigMap holding what this store
// last confirmed, or a write it is unsure of, is its own; anything else is
// someone else's and is not written over. On an error the store stays
// unsure.
func (s *ConfigMapStore) readBack(ctx context.Context, b []byte) (bool, error) {
	var cm corev1.ConfigMap
	err := s.Client.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: s.Name}, &cm)
	if apierrors.IsNotFound(err) {
		// Only a Create may still be made.
		s.exists, s.confirmed = false, nil
		s.unsure = slices.DeleteFunc(s.unsure, func(w write) bool { return w.base != "" })
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("reading ConfigMap %s/%s back: %w", s.Namespace, s.Name, err)
	}
	got := cm.BinaryData[DataKey]
	made := func(w write) bool { return bytes.Equal(w.content, got) }
	if !bytes.Equal(got, s.confirmed) && !slices.ContainsFunc(s.unsure, made) {
		return false, fmt.Errorf("ConfigMap %s/%s holds a state this tracker did not write (resourceVersion %s); not overwriting it", s.Namespace, s.Name, cm.ResourceVersion)
	}
	// A write still based on this version may yet be made; any other
	// was made, or can no longer be.
	s.unsure = slices.DeleteFunc(s.unsure, func(w write) bool { return made(w) || w.base != cm.ResourceVersion })
	s.exists, s.resourceVersion, s.confirmed = true, cm.ResourceVersion, got
	return bytes.Equal(got, b), nil
}
