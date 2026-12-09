package merkle

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
)

func TestSHA256Hasher(t *testing.T) {
	if got := SHA256.Size(); got != 32 {
		t.Errorf("Size() = %d, want 32", got)
	}
	for _, tc := range []struct {
		name string
		got  []byte
		want string
	}{
		{"EmptyRoot", SHA256.EmptyRoot(), ctRoots[0]},
		{"HashLeaf", SHA256.HashLeaf(nil), ctRoots[1]},
		{
			"HashChildren",
			SHA256.HashChildren(SHA256.HashLeaf(hx("")), SHA256.HashLeaf(hx("00"))),
			ctRoots[2],
		},
	} {
		if got := hex.EncodeToString(tc.got); got != tc.want {
			t.Errorf("%s = %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestEmptyRootIsCopy(t *testing.T) {
	SHA256.EmptyRoot()[0] ^= 0xff
	if got := hex.EncodeToString(SHA256.EmptyRoot()); got != ctRoots[0] {
		t.Errorf("EmptyRoot changed after modifying a returned copy: %s", got)
	}
}

func TestNewHasherSHA512(t *testing.T) {
	h := NewHasher(sha512.New)
	if got := h.Size(); got != 64 {
		t.Fatalf("Size() = %d, want 64", got)
	}

	data := testData(13)
	tree := New(data, WithHasher(h))
	if tree.Hasher() != h {
		t.Fatal("tree does not use the configured hasher")
	}
	root := tree.Root()
	if len(root) != 64 {
		t.Fatalf("root is %d bytes, want 64", len(root))
	}
	if want := refRoot(h, data); !bytes.Equal(root, want) {
		t.Fatalf("root %x, want %x", root, want)
	}
	for i := range data {
		p, _ := tree.Prove(i)
		if err := Verify(root, data[i], p, WithHasher(h)); err != nil {
			t.Fatalf("leaf %d: %v", i, err)
		}
		// The default SHA-256 hasher must reject 64-byte hashes.
		if err := Verify(root, data[i], p); !errors.Is(err, ErrInvalidProof) {
			t.Fatalf("leaf %d verified with the wrong hasher (err = %v)", i, err)
		}
	}
}

func TestHasherConcurrentUse(t *testing.T) {
	data := testData(64)
	want := New(data).Root()

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < 20; k++ {
				if got := New(data).Root(); !bytes.Equal(got, want) {
					errs <- errors.New("concurrent trees produced different roots")
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
