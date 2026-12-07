/*
Copyright 2019 Google LLC

SPDX-License-Identifier: Apache-2.0
*/

// Package primitiveset provides a container for a set of primitives built from a keyset.Handle.
//
// It replaces github.com/tink-crypto/tink-go/v2/core/primitiveset together with the
// keyset.Handle.Primitives() and keyset.Handle.PrimitivesWithKeyManager() functions, which were
// removed from tink-go's public API.
package primitiveset

import (
	"errors"
	"fmt"

	"github.com/tink-crypto/tink-go/v2/core/cryptofmt"
	"github.com/tink-crypto/tink-go/v2/core/registry"
	"github.com/tink-crypto/tink-go/v2/insecurecleartextkeyset"
	"github.com/tink-crypto/tink-go/v2/keyset"
	tinkpb "github.com/tink-crypto/tink-go/v2/proto/tink_go_proto"
)

// Entry represents a single entry in the keyset. In addition to the actual
// primitive, it holds the identifier and status of the primitive.
type Entry struct {
	KeyID      uint32
	Primitive  any
	Prefix     string
	PrefixType tinkpb.OutputPrefixType
	Status     tinkpb.KeyStatusType
	TypeURL    string
}

// PrimitiveSet is used for supporting key rotation: primitives can be members
// of sets of primitives where each entry has a prefix (determined by the key's
// output prefix type) used to select the matching primitive.
type PrimitiveSet struct {
	// Primary entry.
	Primary *Entry

	// Entries maps a ciphertext prefix to the list of primitives sharing that prefix.
	Entries map[string][]*Entry

	// EntriesInKeysetOrder stores entries in the original keyset key order.
	EntriesInKeysetOrder []*Entry
}

// New returns an empty instance of PrimitiveSet.
func New() *PrimitiveSet {
	return &PrimitiveSet{
		Entries:              make(map[string][]*Entry),
		EntriesInKeysetOrder: make([]*Entry, 0),
	}
}

// RawEntries returns all primitives in the set that have RAW prefix.
func (ps *PrimitiveSet) RawEntries() ([]*Entry, error) {
	return ps.EntriesForPrefix(cryptofmt.RawPrefix)
}

// EntriesForPrefix returns all primitives in the set that have the given prefix.
func (ps *PrimitiveSet) EntriesForPrefix(prefix string) ([]*Entry, error) {
	result, found := ps.Entries[prefix]
	if !found {
		return []*Entry{}, nil
	}

	return result, nil
}

// Add creates a new entry in the primitive set and returns the added entry.
func (ps *PrimitiveSet) Add(primitive any, key *tinkpb.Keyset_Key) (*Entry, error) {
	if key == nil || primitive == nil {
		return nil, errors.New("primitive_set: key and primitive must not be nil")
	}

	if key.GetKeyData() == nil {
		return nil, errors.New("primitive_set: keyData must not be nil")
	}

	if key.GetStatus() != tinkpb.KeyStatusType_ENABLED {
		return nil, errors.New("primitive_set: The key must be ENABLED")
	}

	prefix, err := cryptofmt.OutputPrefix(key)
	if err != nil {
		return nil, fmt.Errorf("primitive_set: %w", err)
	}

	e := &Entry{
		KeyID:      key.GetKeyId(),
		Primitive:  primitive,
		Prefix:     prefix,
		PrefixType: key.GetOutputPrefixType(),
		Status:     key.GetStatus(),
		TypeURL:    key.GetKeyData().GetTypeUrl(),
	}

	ps.Entries[prefix] = append(ps.Entries[prefix], e)
	ps.EntriesInKeysetOrder = append(ps.EntriesInKeysetOrder, e)

	return e, nil
}

// Primitives creates a set of primitives corresponding to the keys with status=ENABLED in the
// keyset of the given keyset handle, using the key managers present in the global registry.
// Keys with status!=ENABLED are skipped.
func Primitives(h *keyset.Handle) (*PrimitiveSet, error) {
	p, err := primitives(h, nil)
	if err != nil {
		return nil, fmt.Errorf("handle.Primitives: %w", err)
	}

	return p, nil
}

// PrimitivesWithKeyManager creates a set of primitives corresponding to the keys with
// status=ENABLED in the keyset of the given keyset handle, using the given key manager (instead
// of registered key managers) for keys supported by it. Keys not supported by the key manager
// are handled by matching registered key managers (if present), and keys with status!=ENABLED
// are skipped.
func PrimitivesWithKeyManager(h *keyset.Handle, km registry.KeyManager) (*PrimitiveSet, error) {
	p, err := primitives(h, km)
	if err != nil {
		return nil, fmt.Errorf("handle.PrimitivesWithKeyManager: %w", err)
	}

	return p, nil
}

func primitives(h *keyset.Handle, km registry.KeyManager) (*PrimitiveSet, error) {
	if h == nil {
		return nil, errors.New("nil keyset handle")
	}

	ks := insecurecleartextkeyset.KeysetMaterial(h)

	if err := keyset.Validate(ks); err != nil {
		return nil, fmt.Errorf("invalid keyset: %w", err)
	}

	primitiveSet := New()

	for _, key := range ks.GetKey() {
		if key.GetStatus() != tinkpb.KeyStatusType_ENABLED {
			continue
		}

		var (
			primitive any
			err       error
		)

		if km != nil && km.DoesSupport(key.GetKeyData().GetTypeUrl()) {
			primitive, err = km.Primitive(key.GetKeyData().GetValue())
		} else {
			primitive, err = registry.PrimitiveFromKeyData(key.GetKeyData())
		}

		if err != nil {
			return nil, fmt.Errorf("cannot get primitive from key: %w", err)
		}

		entry, err := primitiveSet.Add(primitive, key)
		if err != nil {
			return nil, fmt.Errorf("cannot add primitive: %w", err)
		}

		if key.GetKeyId() == ks.GetPrimaryKeyId() {
			primitiveSet.Primary = entry
		}
	}

	return primitiveSet, nil
}
