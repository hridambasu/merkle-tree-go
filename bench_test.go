package merkle

import (
	"fmt"
	"testing"
)

var sizes = []int{1 << 10, 1 << 16}

func BenchmarkNew(b *testing.B) {
	for _, n := range sizes {
		data := testData(n)
		b.Run(fmt.Sprintf("leaves=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				New(data)
			}
		})
	}
}

func BenchmarkAppend(b *testing.B) {
	leaf := []byte("leaf")
	b.ReportAllocs()
	tree := New(nil)
	for i := 0; i < b.N; i++ {
		tree.Append(leaf)
	}
}

func BenchmarkUpdate(b *testing.B) {
	for _, n := range sizes {
		tree := New(testData(n))
		leaf := []byte("updated")
		b.Run(fmt.Sprintf("leaves=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if err := tree.Update(i%n, leaf); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkProve(b *testing.B) {
	for _, n := range sizes {
		tree := New(testData(n))
		b.Run(fmt.Sprintf("leaves=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := tree.Prove(i % n); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, n := range sizes {
		data := testData(n)
		tree := New(data)
		root := tree.Root()
		i := n / 3
		p, _ := tree.Prove(i)
		b.Run(fmt.Sprintf("leaves=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for k := 0; k < b.N; k++ {
				if err := Verify(root, data[i], p); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
