package merkle

import (
	"bytes"
	"testing"
)

// FuzzTree builds trees from arbitrary leaves, then checks the root against
// the RFC 6962 reference, every proof, and an update followed by an append.
func FuzzTree(f *testing.F) {
	f.Add([]byte("alice,bob,carol,dave,eve"), uint16(2), []byte("mallory"))
	f.Add([]byte(""), uint16(0), []byte(""))
	f.Add([]byte(",,,"), uint16(3), []byte{0})
	f.Add(bytes.Repeat([]byte("x,"), 33), uint16(31), []byte("y"))

	f.Fuzz(func(t *testing.T, blob []byte, at uint16, value []byte) {
		data := bytes.Split(blob, []byte(","))
		if len(data) > 300 {
			data = data[:300]
		}
		tree := New(data)
		if !bytes.Equal(tree.Root(), refRoot(SHA256, data)) {
			t.Fatal("root differs from the RFC 6962 reference")
		}
		for i := range data {
			p, err := tree.Prove(i)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(tree.Root(), data[i], p); err != nil {
				t.Fatalf("leaf %d: %v", i, err)
			}
		}

		i := int(at) % len(data)
		data[i] = value
		if err := tree.Update(i, value); err != nil {
			t.Fatal(err)
		}
		data = append(data, value)
		tree.Append(value)
		if !bytes.Equal(tree.Root(), refRoot(SHA256, data)) {
			t.Fatal("root after Update and Append differs from the RFC 6962 reference")
		}
		p, _ := tree.Prove(i)
		if err := Verify(tree.Root(), value, p); err != nil {
			t.Fatalf("updated leaf %d: %v", i, err)
		}
	})
}

// FuzzRootFromProof feeds arbitrary proofs to the verifier, which must
// return an error or a root, never panic.
func FuzzRootFromProof(f *testing.F) {
	tree := New(ctLeaves())
	p, _ := tree.Prove(5)
	leaf, _ := tree.LeafHash(5)
	f.Add(leaf, uint64(5), uint64(8), bytes.Join(p.Path, nil))
	f.Add([]byte{}, uint64(0), uint64(0), []byte{})
	f.Add(leaf, ^uint64(0), ^uint64(0), leaf)

	f.Fuzz(func(t *testing.T, leafHash []byte, index, size uint64, flat []byte) {
		var path [][]byte
		for len(flat) >= 32 && len(path) < 70 {
			path = append(path, flat[:32])
			flat = flat[32:]
		}
		if len(flat) > 0 {
			path = append(path, flat)
		}
		root, err := RootFromProof(leafHash, Proof{Index: index, TreeSize: size, Path: path})
		if err == nil && len(root) != SHA256.Size() {
			t.Fatalf("root is %d bytes", len(root))
		}
	})
}
