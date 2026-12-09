package merkle

import (
	"bytes"
	"errors"
	"fmt"
)

// ErrIndexOutOfRange is returned when a leaf index does not refer to a leaf
// of the tree.
var ErrIndexOutOfRange = errors.New("merkle: leaf index out of range")

// Option configures a Tree or a proof verification.
type Option func(*config)

type config struct {
	hasher Hasher
}

// WithHasher selects the Hasher to use. The default is SHA256.
// A nil Hasher leaves the default in place.
func WithHasher(h Hasher) Option {
	return func(c *config) {
		if h != nil {
			c.hasher = h
		}
	}
}

func newConfig(opts []Option) config {
	c := config{hasher: SHA256}
	for _, opt := range opts {
		opt(&c)
	}
	return c
}

// Tree is an in-memory binary Merkle tree.
//
// The zero value is an empty tree that uses SHA256. A Tree is not safe for
// concurrent use when one of the goroutines calls Append or Update; callers
// that share a Tree must synchronise access themselves.
type Tree struct {
	hasher Hasher

	// levels[0] holds the leaf hashes and the last level holds the root.
	// A node with no right sibling is carried up to the next level as is,
	// so the same slice can appear on several levels. Hashes are replaced,
	// never modified in place, which keeps that sharing safe.
	levels [][][]byte
}

// New returns a tree whose leaves hold the given data, in order. A nil or
// empty data slice gives an empty tree. New runs in O(n) time.
func New(data [][]byte, opts ...Option) *Tree {
	t := &Tree{hasher: newConfig(opts).hasher}

	level := make([][]byte, len(data))
	for i, d := range data {
		level[i] = t.hasher.HashLeaf(d)
	}
	t.levels = [][][]byte{level}

	for len(level) > 1 {
		next := make([][]byte, (len(level)+1)/2)
		for i := range next {
			next[i] = t.parent(level, 2*i)
		}
		t.levels = append(t.levels, next)
		level = next
	}
	return t
}

// Hasher returns the Hasher the tree uses.
func (t *Tree) Hasher() Hasher {
	if t.hasher == nil {
		return SHA256
	}
	return t.hasher
}

// Len returns the number of leaves in the tree.
func (t *Tree) Len() int {
	if len(t.levels) == 0 {
		return 0
	}
	return len(t.levels[0])
}

// Root returns the root hash of the tree. The root of an empty tree is the
// Hasher's EmptyRoot.
func (t *Tree) Root() []byte {
	if t.Len() == 0 {
		return t.Hasher().EmptyRoot()
	}
	return bytes.Clone(t.levels[len(t.levels)-1][0])
}

// LeafHash returns the hash of the leaf at index i.
func (t *Tree) LeafHash(i int) ([]byte, error) {
	if err := t.checkIndex(i); err != nil {
		return nil, err
	}
	return bytes.Clone(t.levels[0][i]), nil
}

// Append adds a leaf holding data to the end of the tree and returns its
// index. It rehashes only the path from the new leaf to the root, in
// amortised O(log n) time.
func (t *Tree) Append(data []byte) int {
	if t.hasher == nil {
		t.hasher = SHA256
	}
	if len(t.levels) == 0 {
		t.levels = [][][]byte{nil}
	}
	i := len(t.levels[0])
	t.levels[0] = append(t.levels[0], t.hasher.HashLeaf(data))
	t.rehash(i)
	return i
}

// Update replaces the data of the leaf at index i. It rehashes only the path
// from that leaf to the root, in O(log n) time.
func (t *Tree) Update(i int, data []byte) error {
	if err := t.checkIndex(i); err != nil {
		return err
	}
	t.levels[0][i] = t.hasher.HashLeaf(data)
	t.rehash(i)
	return nil
}

// Prove returns an inclusion proof for the leaf at index i, valid for the
// tree's current root. It runs in O(log n) time.
func (t *Tree) Prove(i int) (Proof, error) {
	if err := t.checkIndex(i); err != nil {
		return Proof{}, err
	}
	p := Proof{Index: uint64(i), TreeSize: uint64(t.Len())}
	n := pathLen(p.Index, p.TreeSize)
	p.Path = make([][]byte, 0, n)
	// Copy all sibling hashes into one buffer to save allocations.
	buf := make([]byte, 0, n*t.hasher.Size())
	for d := 0; d < len(t.levels)-1; d++ {
		// A node without a sibling is carried up, so it adds no hash.
		if sibling := i ^ 1; sibling < len(t.levels[d]) {
			start := len(buf)
			buf = append(buf, t.levels[d][sibling]...)
			p.Path = append(p.Path, buf[start:len(buf):len(buf)])
		}
		i /= 2
	}
	return p, nil
}

// parent returns the hash of the parent of level[left] and level[left+1], or
// level[left] itself when it has no right sibling.
func (t *Tree) parent(level [][]byte, left int) []byte {
	if left+1 < len(level) {
		return t.hasher.HashChildren(level[left], level[left+1])
	}
	return level[left]
}

// rehash recomputes every ancestor of leaf i, adding nodes and a new top
// level when the tree has grown.
func (t *Tree) rehash(i int) {
	for d := 0; len(t.levels[d]) > 1; d++ {
		if d+1 == len(t.levels) {
			t.levels = append(t.levels, nil)
		}
		p := i / 2
		h := t.parent(t.levels[d], 2*p)
		if up := t.levels[d+1]; p < len(up) {
			up[p] = h
		} else {
			t.levels[d+1] = append(up, h)
		}
		i = p
	}
}

func (t *Tree) checkIndex(i int) error {
	if n := t.Len(); i < 0 || i >= n {
		return fmt.Errorf("%w: index %d, tree has %d leaves", ErrIndexOutOfRange, i, n)
	}
	return nil
}
