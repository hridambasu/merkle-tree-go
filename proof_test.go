package merkle

import (
	"bytes"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"math"
	"testing"
)

func TestVerifyEveryLeaf(t *testing.T) {
	for n := 1; n <= 40; n++ {
		data := testData(n)
		tree := New(data)
		root := tree.Root()
		for i := range data {
			p, err := tree.Prove(i)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(root, data[i], p); err != nil {
				t.Fatalf("n=%d i=%d: %v", n, i, err)
			}
			if err := Verify(root, []byte("not a leaf"), p); !errors.Is(err, ErrInvalidProof) {
				t.Fatalf("n=%d i=%d: wrong leaf accepted (err = %v)", n, i, err)
			}
		}
	}
}

func TestRootFromProof(t *testing.T) {
	data := testData(11)
	tree := New(data)
	for i := range data {
		p, _ := tree.Prove(i)
		leaf, _ := tree.LeafHash(i)
		got, err := RootFromProof(leaf, p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, tree.Root()) {
			t.Errorf("leaf %d: RootFromProof = %x, want %x", i, got, tree.Root())
		}
		if err := VerifyHash(tree.Root(), leaf, p); err != nil {
			t.Errorf("leaf %d: VerifyHash: %v", i, err)
		}
	}
}

func TestVerifyHashRejectsBadLeafHash(t *testing.T) {
	tree := New(testData(4))
	p, _ := tree.Prove(0)
	for _, leaf := range [][]byte{nil, make([]byte, 31), make([]byte, 33)} {
		if err := VerifyHash(tree.Root(), leaf, p); !errors.Is(err, ErrInvalidProof) {
			t.Errorf("%d-byte leaf hash: error = %v, want ErrInvalidProof", len(leaf), err)
		}
	}
}

func TestPathLen(t *testing.T) {
	for n := 1; n <= 100; n++ {
		tree := New(testData(n))
		for i := 0; i < n; i++ {
			p, _ := tree.Prove(i)
			if got := pathLen(uint64(i), uint64(n)); got != len(p.Path) {
				t.Fatalf("pathLen(%d, %d) = %d, want %d", i, n, got, len(p.Path))
			}
		}
	}
}

// TestTamperedProofs checks that every way of altering a valid proof, the
// leaf or the root makes verification fail.
func TestTamperedProofs(t *testing.T) {
	leaves := ctLeaves()
	for _, c := range []struct{ index, size int }{{0, 8}, {5, 8}, {2, 3}, {4, 5}, {1, 5}} {
		tree := New(leaves[:c.size])
		root := tree.Root()
		leaf := leaves[c.index]
		valid, err := tree.Prove(c.index)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(root, leaf, valid); err != nil {
			t.Fatalf("valid proof rejected: %v", err)
		}

		type mutation struct {
			name string
			root []byte
			leaf []byte
			p    Proof
		}
		var cases []mutation
		add := func(name string, f func(m *mutation)) {
			m := mutation{name: name, root: root, leaf: leaf, p: cloneProof(valid)}
			f(&m)
			cases = append(cases, m)
		}

		add("wrong leaf", func(m *mutation) { m.leaf = []byte("wrong") })
		add("empty root", func(m *mutation) { m.root = SHA256.EmptyRoot() })
		add("nil root", func(m *mutation) { m.root = nil })
		add("flipped root", func(m *mutation) { m.root = flip(root) })
		add("index+1", func(m *mutation) { m.p.Index++ })
		add("index-1", func(m *mutation) { m.p.Index-- }) // wraps for index 0
		add("index^2", func(m *mutation) { m.p.Index ^= 2 })
		add("index=size", func(m *mutation) { m.p.Index = m.p.TreeSize })
		add("max index", func(m *mutation) { m.p.Index = math.MaxUint64 })
		add("size*2", func(m *mutation) { m.p.TreeSize *= 2 })
		add("size/2", func(m *mutation) { m.p.TreeSize /= 2 })
		add("size 0", func(m *mutation) { m.p.TreeSize = 0 })
		add("max size", func(m *mutation) { m.p.TreeSize = math.MaxUint64 })
		add("extra hash", func(m *mutation) { m.p.Path = append(m.p.Path, root) })
		add("leading hash", func(m *mutation) { m.p.Path = append([][]byte{root}, m.p.Path...) })
		add("short hash", func(m *mutation) { m.p.Path = append(m.p.Path, []byte{1, 2, 3}) })
		add("empty hash", func(m *mutation) { m.p.Path = append([][]byte{{}}, m.p.Path...) })
		for i := range valid.Path {
			add("flipped path", func(m *mutation) { m.p.Path[i] = flip(m.p.Path[i]) })
			add("dropped hash", func(m *mutation) {
				m.p.Path = append(m.p.Path[:i:i], m.p.Path[i+1:]...)
			})
			add("truncated hash", func(m *mutation) { m.p.Path[i] = m.p.Path[i][:31] })
		}
		if len(valid.Path) >= 2 {
			add("swapped hashes", func(m *mutation) { m.p.Path[0], m.p.Path[1] = m.p.Path[1], m.p.Path[0] })
		}

		for _, m := range cases {
			if err := Verify(m.root, m.leaf, m.p); !errors.Is(err, ErrInvalidProof) {
				t.Errorf("%d/%d %s: error = %v, want ErrInvalidProof", c.index, c.size, m.name, err)
			}
		}
	}
}

// TestSecondPreimage checks that an interior node cannot be presented as a
// leaf. Without separate leaf and node prefixes, the concatenation of two
// child hashes would be a leaf whose hash equals the root.
func TestSecondPreimage(t *testing.T) {
	tree := New([][]byte{[]byte("a"), []byte("b")})
	root := tree.Root()
	l0, _ := tree.LeafHash(0)
	l1, _ := tree.LeafHash(1)
	forged := append(append([]byte(nil), l0...), l1...)

	if err := Verify(root, forged, Proof{Index: 0, TreeSize: 1}); !errors.Is(err, ErrInvalidProof) {
		t.Errorf("forged leaf accepted (err = %v)", err)
	}
	if bytes.Equal(New([][]byte{forged}).Root(), root) {
		t.Error("one-leaf tree of child hashes has the same root as the two-leaf tree")
	}
}

func TestVerifyWithOtherHasherFails(t *testing.T) {
	data := testData(4)
	tree := New(data)
	p, _ := tree.Prove(1)
	if err := Verify(tree.Root(), data[1], p, WithHasher(NewHasher(sha512.New512_256))); !errors.Is(err, ErrInvalidProof) {
		t.Errorf("proof verified with a different hasher (err = %v)", err)
	}
}

func TestProofJSON(t *testing.T) {
	tree := New(ctLeaves()[:3])
	p, _ := tree.Prove(2)

	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"index":2,"tree_size":3,"path":["fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125"]}`
	if string(b) != want {
		t.Errorf("json.Marshal = %s, want %s", b, want)
	}

	var got Proof
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Index != p.Index || got.TreeSize != p.TreeSize || !equalPaths(got.Path, p.Path) {
		t.Errorf("round trip = %+v, want %+v", got, p)
	}
}

func TestProofJSONEmptyPath(t *testing.T) {
	b, err := json.Marshal(Proof{Index: 0, TreeSize: 1})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"index":0,"tree_size":1,"path":[]}`; string(b) != want {
		t.Errorf("json.Marshal = %s, want %s", b, want)
	}
}

func TestProofJSONErrors(t *testing.T) {
	for _, in := range []string{
		`{"index":0,"tree_size":2,"path":["zz"]}`,
		`{"index":"zero"}`,
		`[]`,
	} {
		var p Proof
		if err := json.Unmarshal([]byte(in), &p); err == nil {
			t.Errorf("json.Unmarshal(%s) succeeded", in)
		}
	}
}

func cloneProof(p Proof) Proof {
	c := Proof{Index: p.Index, TreeSize: p.TreeSize}
	for _, h := range p.Path {
		c.Path = append(c.Path, bytes.Clone(h))
	}
	return c
}

func flip(b []byte) []byte {
	c := bytes.Clone(b)
	c[len(c)-1] ^= 0x01
	return c
}
