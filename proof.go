package merkle

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrInvalidProof is returned when an inclusion proof is malformed or does
// not lead to the expected root.
var ErrInvalidProof = errors.New("merkle: invalid proof")

// Proof is an inclusion proof: evidence that a leaf sits at a given index of
// a tree with a known root. It is the audit path of RFC 6962, Section 2.1.1.
type Proof struct {
	// Index is the position of the leaf, counting from zero.
	Index uint64

	// TreeSize is the number of leaves in the tree the proof was made for.
	TreeSize uint64

	// Path holds the sibling hashes on the way from the leaf to the root,
	// starting next to the leaf. Whether each sibling is a left or a right
	// child follows from Index and TreeSize.
	Path [][]byte
}

// Verify reports whether data is the leaf at p.Index of a tree of
// p.TreeSize leaves whose root is root. It returns nil when the proof holds
// and an error wrapping ErrInvalidProof when it does not.
//
// Verify uses SHA256 unless WithHasher selects another Hasher, which must be
// the one the tree was built with.
func Verify(root, data []byte, p Proof, opts ...Option) error {
	h := newConfig(opts).hasher
	return VerifyHash(root, h.HashLeaf(data), p, WithHasher(h))
}

// VerifyHash is like Verify, but takes the hash of the leaf instead of its
// data.
func VerifyHash(root, leafHash []byte, p Proof, opts ...Option) error {
	got, err := RootFromProof(leafHash, p, opts...)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, root) {
		return fmt.Errorf("%w: computed root %x, want %x", ErrInvalidProof, got, root)
	}
	return nil
}

// RootFromProof returns the root of the tree that the proof p places
// leafHash in. Comparing the result with a trusted root completes the
// verification. It implements RFC 9162, Section 2.1.3.2.
func RootFromProof(leafHash []byte, p Proof, opts ...Option) ([]byte, error) {
	h := newConfig(opts).hasher
	if p.Index >= p.TreeSize {
		return nil, fmt.Errorf("%w: index %d is outside a tree of %d leaves", ErrInvalidProof, p.Index, p.TreeSize)
	}
	if len(leafHash) != h.Size() {
		return nil, fmt.Errorf("%w: leaf hash is %d bytes, want %d", ErrInvalidProof, len(leafHash), h.Size())
	}
	if want := pathLen(p.Index, p.TreeSize); len(p.Path) != want {
		return nil, fmt.Errorf("%w: path has %d hashes, want %d", ErrInvalidProof, len(p.Path), want)
	}

	// fn is the index of the current node within its level and sn the index
	// of the last node of that level.
	fn, sn := p.Index, p.TreeSize-1
	r := leafHash
	for i, sibling := range p.Path {
		if len(sibling) != h.Size() {
			return nil, fmt.Errorf("%w: path[%d] is %d bytes, want %d", ErrInvalidProof, i, len(sibling), h.Size())
		}
		if fn%2 == 1 || fn == sn {
			r = h.HashChildren(sibling, r)
			// Skip the levels where the node had no sibling and was carried
			// up unchanged.
			for fn%2 == 0 && fn != 0 {
				fn /= 2
				sn /= 2
			}
		} else {
			r = h.HashChildren(r, sibling)
		}
		fn /= 2
		sn /= 2
	}
	return r, nil
}

// pathLen returns the number of hashes in the inclusion proof for leaf
// index of a tree of size leaves, where index < size.
func pathLen(index, size uint64) int {
	n := 0
	for fn, sn := index, size-1; sn > 0; fn, sn = fn/2, sn/2 {
		// A node with no right sibling contributes no hash.
		if fn%2 == 1 || fn < sn {
			n++
		}
	}
	return n
}

type proofJSON struct {
	Index    uint64   `json:"index"`
	TreeSize uint64   `json:"tree_size"`
	Path     []string `json:"path"`
}

// MarshalJSON encodes the proof as a JSON object with hex-encoded hashes:
//
//	{"index":2,"tree_size":5,"path":["8d7a…","4f9b…"]}
func (p Proof) MarshalJSON() ([]byte, error) {
	v := proofJSON{
		Index:    p.Index,
		TreeSize: p.TreeSize,
		Path:     make([]string, len(p.Path)),
	}
	for i, h := range p.Path {
		v.Path[i] = hex.EncodeToString(h)
	}
	return json.Marshal(v)
}

// UnmarshalJSON decodes a proof in the format written by MarshalJSON.
func (p *Proof) UnmarshalJSON(b []byte) error {
	var v proofJSON
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	path := make([][]byte, len(v.Path))
	for i, s := range v.Path {
		h, err := hex.DecodeString(s)
		if err != nil {
			return fmt.Errorf("merkle: decoding path[%d]: %w", i, err)
		}
		path[i] = h
	}
	*p = Proof{Index: v.Index, TreeSize: v.TreeSize, Path: path}
	return nil
}
