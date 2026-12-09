package merkle

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"
)

// The vectors below are the RFC 6962 test data published with the
// Certificate Transparency reference implementations.

func ctLeaves() [][]byte {
	return [][]byte{
		hx(""),
		hx("00"),
		hx("10"),
		hx("2021"),
		hx("3031"),
		hx("40414243"),
		hx("5051525354555657"),
		hx("606162636465666768696a6b6c6d6e6f"),
	}
}

// ctRoots[n] is the root of the tree built from the first n of ctLeaves.
var ctRoots = []string{
	"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
	"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
	"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
	"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
	"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
	"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
	"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
	"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
}

var ctProofs = []struct {
	index, size int
	path        []string
}{
	{0, 1, nil},
	{0, 2, []string{
		"96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
	}},
	{1, 2, []string{
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
	}},
	{2, 3, []string{
		"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
	}},
	{1, 5, []string{
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		"5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
		"bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
	}},
	{0, 8, []string{
		"96a296d224f285c67bee93c30f8a309157f0daa35dc5b87e410b78630a09cfc7",
		"5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e",
		"6b47aaf29ee3c2af9af889bc1fb9254dabd31177f16232dd6aab035ca39bf6e4",
	}},
	{5, 8, []string{
		"bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
		"ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
		"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
	}},
}

func TestRFC6962Roots(t *testing.T) {
	leaves := ctLeaves()
	for n, want := range ctRoots {
		if got := hex.EncodeToString(New(leaves[:n]).Root()); got != want {
			t.Errorf("root of %d leaves = %s, want %s", n, got, want)
		}
	}
}

func TestRFC6962Proofs(t *testing.T) {
	leaves := ctLeaves()
	for _, tc := range ctProofs {
		t.Run(fmt.Sprintf("%d/%d", tc.index, tc.size), func(t *testing.T) {
			tree := New(leaves[:tc.size])
			p, err := tree.Prove(tc.index)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Path) != len(tc.path) {
				t.Fatalf("path has %d hashes, want %d", len(p.Path), len(tc.path))
			}
			for i := range tc.path {
				if got := hex.EncodeToString(p.Path[i]); got != tc.path[i] {
					t.Errorf("path[%d] = %s, want %s", i, got, tc.path[i])
				}
			}
			root := hx(ctRoots[tc.size])
			if err := Verify(root, leaves[tc.index], p); err != nil {
				t.Errorf("Verify: %v", err)
			}
		})
	}
}

// refRoot is the Merkle Tree Hash of RFC 6962, Section 2.1, written as the
// recursive definition in the RFC.
func refRoot(h Hasher, d [][]byte) []byte {
	switch n := len(d); n {
	case 0:
		return h.EmptyRoot()
	case 1:
		return h.HashLeaf(d[0])
	default:
		k := split(n)
		return h.HashChildren(refRoot(h, d[:k]), refRoot(h, d[k:]))
	}
}

// refPath is the audit path PATH(m, D[n]) of RFC 6962, Section 2.1.1.
func refPath(h Hasher, m int, d [][]byte) [][]byte {
	n := len(d)
	if n <= 1 {
		return nil
	}
	k := split(n)
	if m < k {
		return append(refPath(h, m, d[:k]), refRoot(h, d[k:]))
	}
	return append(refPath(h, m-k, d[k:]), refRoot(h, d[:k]))
}

// split returns the largest power of two smaller than n, for n > 1.
func split(n int) int {
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}

// TestMatchesReference compares every root and proof of trees with up to
// 70 leaves against the recursive definitions in RFC 6962.
func TestMatchesReference(t *testing.T) {
	for n := 0; n <= 70; n++ {
		data := testData(n)
		tree := New(data)
		if got, want := tree.Root(), refRoot(SHA256, data); !bytes.Equal(got, want) {
			t.Fatalf("n=%d: root %x, want %x", n, got, want)
		}
		for m := 0; m < n; m++ {
			p, err := tree.Prove(m)
			if err != nil {
				t.Fatalf("n=%d m=%d: %v", n, m, err)
			}
			if want := refPath(SHA256, m, data); !equalPaths(p.Path, want) {
				t.Fatalf("n=%d m=%d: path %x, want %x", n, m, p.Path, want)
			}
		}
	}
}

func equalPaths(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func hx(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func testData(n int) [][]byte {
	data := make([][]byte, n)
	for i := range data {
		data[i] = []byte(fmt.Sprintf("leaf-%d", i))
	}
	return data
}
