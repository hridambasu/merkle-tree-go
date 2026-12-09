package merkle

import (
	"crypto/sha256"
	"hash"
	"sync"
)

// Domain-separation prefixes defined in RFC 6962, Section 2.1.
var (
	leafPrefix = []byte{0x00}
	nodePrefix = []byte{0x01}
)

// Hasher defines how the leaves and interior nodes of a tree are hashed.
//
// Implementations must encode leaves and interior nodes differently, so that
// the hash of an interior node can never also be the hash of a leaf.
// Hashers returned by NewHasher do this with the prefixes from RFC 6962.
type Hasher interface {
	// Size returns the length in bytes of every hash the Hasher produces.
	Size() int

	// EmptyRoot returns the root hash of a tree with no leaves.
	EmptyRoot() []byte

	// HashLeaf returns the hash of a leaf holding data.
	HashLeaf(data []byte) []byte

	// HashChildren returns the hash of an interior node whose children have
	// the hashes left and right.
	HashChildren(left, right []byte) []byte
}

// SHA256 is the RFC 6962 Hasher built on SHA-256. It is the default Hasher
// for trees and proof verification, and it produces the same roots as
// Certificate Transparency logs.
var SHA256 = NewHasher(sha256.New)

// NewHasher returns an RFC 6962 Hasher built on the hash function that
// newHash constructs, for example sha512.New:
//
//	leaf hash  = H(0x00 || data)
//	node hash  = H(0x01 || left || right)
//	empty root = H("")
//
// The returned Hasher is safe for concurrent use.
func NewHasher(newHash func() hash.Hash) Hasher {
	d := newHash()
	h := &rfc6962Hasher{
		size:  d.Size(),
		empty: d.Sum(nil),
	}
	h.pool.New = func() any { return newHash() }
	return h
}

type rfc6962Hasher struct {
	pool  sync.Pool // of hash.Hash
	size  int
	empty []byte
}

func (h *rfc6962Hasher) Size() int { return h.size }

func (h *rfc6962Hasher) EmptyRoot() []byte {
	return append([]byte(nil), h.empty...)
}

func (h *rfc6962Hasher) HashLeaf(data []byte) []byte {
	d := h.get()
	d.Write(leafPrefix)
	d.Write(data)
	return h.sum(d)
}

func (h *rfc6962Hasher) HashChildren(left, right []byte) []byte {
	d := h.get()
	d.Write(nodePrefix)
	d.Write(left)
	d.Write(right)
	return h.sum(d)
}

func (h *rfc6962Hasher) get() hash.Hash {
	d := h.pool.Get().(hash.Hash)
	d.Reset()
	return d
}

// sum returns the digest of d and puts d back in the pool.
func (h *rfc6962Hasher) sum(d hash.Hash) []byte {
	out := d.Sum(make([]byte, 0, h.size))
	h.pool.Put(d)
	return out
}
