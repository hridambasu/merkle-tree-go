package merkle

import (
	"bytes"
	"errors"
	"math/rand"
	"testing"
)

func TestEmptyTree(t *testing.T) {
	for name, tree := range map[string]*Tree{
		"New(nil)":   New(nil),
		"zero value": new(Tree),
	} {
		t.Run(name, func(t *testing.T) {
			if n := tree.Len(); n != 0 {
				t.Errorf("Len() = %d, want 0", n)
			}
			if got, want := tree.Root(), SHA256.EmptyRoot(); !bytes.Equal(got, want) {
				t.Errorf("Root() = %x, want %x", got, want)
			}
			if _, err := tree.Prove(0); !errors.Is(err, ErrIndexOutOfRange) {
				t.Errorf("Prove(0) error = %v, want ErrIndexOutOfRange", err)
			}
			if _, err := tree.LeafHash(0); !errors.Is(err, ErrIndexOutOfRange) {
				t.Errorf("LeafHash(0) error = %v, want ErrIndexOutOfRange", err)
			}
			if err := tree.Update(0, []byte("x")); !errors.Is(err, ErrIndexOutOfRange) {
				t.Errorf("Update(0) error = %v, want ErrIndexOutOfRange", err)
			}
		})
	}
}

func TestZeroValueAppend(t *testing.T) {
	data := testData(9)
	var tree Tree
	for _, d := range data {
		tree.Append(d)
	}
	if got, want := tree.Root(), New(data).Root(); !bytes.Equal(got, want) {
		t.Errorf("Root() = %x, want %x", got, want)
	}
	if tree.Hasher() != SHA256 {
		t.Error("zero-value tree does not use SHA256")
	}
}

func TestSingleLeaf(t *testing.T) {
	tree := New([][]byte{[]byte("only")})
	if got, want := tree.Root(), SHA256.HashLeaf([]byte("only")); !bytes.Equal(got, want) {
		t.Errorf("Root() = %x, want leaf hash %x", got, want)
	}
	p, err := tree.Prove(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Path) != 0 {
		t.Errorf("proof path has %d hashes, want 0", len(p.Path))
	}
	if err := Verify(tree.Root(), []byte("only"), p); err != nil {
		t.Errorf("Verify: %v", err)
	}
}

func TestAppendMatchesNew(t *testing.T) {
	data := testData(130)
	tree := New(nil)
	for i, d := range data {
		if idx := tree.Append(d); idx != i {
			t.Fatalf("Append returned index %d, want %d", idx, i)
		}
		want := New(data[:i+1])
		if got := tree.Root(); !bytes.Equal(got, want.Root()) {
			t.Fatalf("after %d appends: root %x, want %x", i+1, got, want.Root())
		}
		if tree.Len() != i+1 {
			t.Fatalf("Len() = %d, want %d", tree.Len(), i+1)
		}
	}
	// Every level must also match a tree built in one go.
	if want := New(data); !equalLevels(tree.levels, want.levels) {
		t.Error("levels of appended tree differ from New")
	}
}

func TestUpdateMatchesNew(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for _, n := range []int{1, 2, 3, 7, 8, 9, 37, 64, 100} {
		data := testData(n)
		tree := New(data)
		for k := 0; k < 3*n; k++ {
			i := rng.Intn(n)
			v := make([]byte, rng.Intn(16))
			rng.Read(v)
			data[i] = v
			if err := tree.Update(i, v); err != nil {
				t.Fatal(err)
			}
		}
		want := New(data)
		if !bytes.Equal(tree.Root(), want.Root()) {
			t.Fatalf("n=%d: root after updates %x, want %x", n, tree.Root(), want.Root())
		}
		if !equalLevels(tree.levels, want.levels) {
			t.Fatalf("n=%d: levels after updates differ from New", n)
		}
		for i := range data {
			p, err := tree.Prove(i)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(tree.Root(), data[i], p); err != nil {
				t.Fatalf("n=%d i=%d: %v", n, i, err)
			}
		}
	}
}

func TestAppendAfterUpdate(t *testing.T) {
	data := testData(5)
	tree := New(data)
	data[4] = []byte("changed")
	if err := tree.Update(4, data[4]); err != nil {
		t.Fatal(err)
	}
	for _, d := range testData(12)[5:] {
		data = append(data, d)
		tree.Append(d)
	}
	if got, want := tree.Root(), New(data).Root(); !bytes.Equal(got, want) {
		t.Errorf("root %x, want %x", got, want)
	}
}

func TestIndexOutOfRange(t *testing.T) {
	tree := New(testData(4))
	for _, i := range []int{-1, 4, 100} {
		if _, err := tree.Prove(i); !errors.Is(err, ErrIndexOutOfRange) {
			t.Errorf("Prove(%d) error = %v, want ErrIndexOutOfRange", i, err)
		}
		if _, err := tree.LeafHash(i); !errors.Is(err, ErrIndexOutOfRange) {
			t.Errorf("LeafHash(%d) error = %v, want ErrIndexOutOfRange", i, err)
		}
		if err := tree.Update(i, nil); !errors.Is(err, ErrIndexOutOfRange) {
			t.Errorf("Update(%d) error = %v, want ErrIndexOutOfRange", i, err)
		}
	}
}

func TestDuplicateLeaves(t *testing.T) {
	// Proofs are tied to an index, so identical leaves get distinct proofs.
	data := [][]byte{[]byte("same"), []byte("same"), []byte("same")}
	tree := New(data)
	for i := range data {
		p, err := tree.Prove(i)
		if err != nil {
			t.Fatal(err)
		}
		if p.Index != uint64(i) {
			t.Errorf("Prove(%d).Index = %d", i, p.Index)
		}
		if err := Verify(tree.Root(), data[i], p); err != nil {
			t.Errorf("Verify leaf %d: %v", i, err)
		}
	}
}

func TestLeafHash(t *testing.T) {
	data := testData(5)
	tree := New(data)
	for i, d := range data {
		got, err := tree.LeafHash(i)
		if err != nil {
			t.Fatal(err)
		}
		if want := SHA256.HashLeaf(d); !bytes.Equal(got, want) {
			t.Errorf("LeafHash(%d) = %x, want %x", i, got, want)
		}
	}
}

func TestReturnedSlicesAreCopies(t *testing.T) {
	tree := New(testData(6))
	root := tree.Root()

	tree.Root()[0] ^= 0xff
	leaf, _ := tree.LeafHash(5)
	leaf[0] ^= 0xff
	p, _ := tree.Prove(5)
	for _, h := range p.Path {
		h[0] ^= 0xff
	}

	if !bytes.Equal(tree.Root(), root) {
		t.Fatal("modifying returned slices changed the tree")
	}
	p, _ = tree.Prove(5)
	if err := Verify(root, []byte("leaf-5"), p); err != nil {
		t.Fatalf("Verify after modifying returned slices: %v", err)
	}
}

func TestWithNilHasherKeepsDefault(t *testing.T) {
	if New(nil, WithHasher(nil)).Hasher() != SHA256 {
		t.Error("WithHasher(nil) replaced the default hasher")
	}
}

func equalLevels(a, b [][][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !equalPaths(a[i], b[i]) {
			return false
		}
	}
	return true
}
