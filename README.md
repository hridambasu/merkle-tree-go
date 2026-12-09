# merkle-tree-go

[![CI](https://github.com/hridambasu/merkle-tree-go/actions/workflows/ci.yml/badge.svg)](https://github.com/hridambasu/merkle-tree-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/hridambasu/merkle-tree-go.svg)](https://pkg.go.dev/github.com/hridambasu/merkle-tree-go)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A small Merkle tree library for Go with inclusion proofs, O(log n) appends
and updates, and hashing compatible with [RFC 6962][rfc6962] (Certificate
Transparency). It has no dependencies outside the standard library and
comes with a command-line tool.

## Features

- **Standard tree hash.** Roots and proofs follow RFC 6962 and are tested
  against the published Certificate Transparency test vectors, so they agree
  with other implementations of the spec.
- **Safe against second-preimage forgery.** Leaves and interior nodes are
  hashed with different prefixes, so an interior node can never pass as a
  leaf.
- **Position-bound proofs.** Each proof carries its leaf index and tree
  size and is checked with the algorithm in [RFC 9162 §2.1.3.2][rfc9162].
  A proof for one position cannot be replayed for another, even when two
  leaves hold the same data.
- **Incremental updates.** `Append` and `Update` rehash only the path from
  the changed leaf to the root.
- **Pluggable hashing.** SHA-256 by default, or any `hash.Hash` constructor
  through `NewHasher`, or a custom `Hasher`.
- **Portable proofs.** Proofs encode to compact JSON with hex-encoded
  hashes.
- **Hashes only.** The tree never stores leaf data.
- **Well tested.** 100% statement coverage of the library, comparison with
  the recursive RFC definitions for every tree of up to 70 leaves, tamper
  tests, and fuzz targets.

## Installation

```sh
go get github.com/hridambasu/merkle-tree-go
```

Command-line tool:

```sh
go install github.com/hridambasu/merkle-tree-go/cmd/merkle@latest
```

Requires Go 1.22 or later.

## Usage

```go
package main

import (
	"fmt"
	"log"

	merkle "github.com/hridambasu/merkle-tree-go"
)

func main() {
	tree := merkle.New([][]byte{
		[]byte("alice"),
		[]byte("bob"),
		[]byte("carol"),
		[]byte("dave"),
		[]byte("eve"),
	})
	root := tree.Root()
	fmt.Printf("root: %x\n", root)
	// root: d371dfca2b0047da03745d65f980e54d42dd368a81a66bc20ba82b55fd664506

	// Prove that "carol" is leaf 2.
	proof, err := tree.Prove(2)
	if err != nil {
		log.Fatal(err)
	}

	// A verifier needs only the trusted root, the leaf data and the proof.
	if err := merkle.Verify(root, []byte("carol"), proof); err != nil {
		log.Fatal(err)
	}

	// Grow and modify the tree in O(log n) per operation.
	tree.Append([]byte("frank"))
	if err := tree.Update(1, []byte("robert")); err != nil {
		log.Fatal(err)
	}
}
```

### Other hash functions

```go
h := merkle.NewHasher(sha512.New)

tree := merkle.New(leaves, merkle.WithHasher(h))
proof, _ := tree.Prove(0)
err := merkle.Verify(tree.Root(), leaves[0], proof, merkle.WithHasher(h))
```

### Sending proofs over the wire

`Proof` implements `json.Marshaler` and `json.Unmarshaler`:

```json
{
  "index": 2,
  "tree_size": 5,
  "path": [
    "262bdada8a2e394abb74edde5b72151581231631a2959b611d54c473639a40f9",
    "3bc1199d175a1cfc2c3fe16b1920a93ca6397484cbda581a4b7c6b920f93ba83",
    "81184d8d95b88dec3583cb6bcf3e696cc92b09747e69c62968f2c99f8b13f981"
  ]
}
```

## API

| Function or method | Description |
| --- | --- |
| `New(data, opts...)` | Build a tree from leaf data in O(n). |
| `(*Tree).Append(data)` | Add a leaf at the end and return its index. |
| `(*Tree).Update(i, data)` | Replace the data of leaf `i`. |
| `(*Tree).Prove(i)` | Return an inclusion proof for leaf `i`. |
| `(*Tree).Root()` | Return the root hash. |
| `(*Tree).Len()`, `(*Tree).LeafHash(i)` | Return the number of leaves, or the hash of leaf `i`. |
| `Verify(root, data, proof, opts...)` | Check that `data` is the leaf the proof claims. |
| `VerifyHash(root, leafHash, proof, opts...)` | Same as `Verify`, from a leaf hash. |
| `RootFromProof(leafHash, proof, opts...)` | Recompute the root implied by a proof. |
| `NewHasher(newHash)`, `WithHasher(h)` | Use a hash function other than SHA-256. |

Errors wrap `ErrIndexOutOfRange` or `ErrInvalidProof`, so callers can test
for them with `errors.Is`. The zero value of `Tree` is an empty tree ready
for use. See the [package documentation][godoc] for details and runnable
examples.

## Command-line tool

`merkle` reads leaves one per line from a file or standard input.

```console
$ printf 'alice\nbob\ncarol\ndave\neve\n' > leaves.txt

$ merkle root leaves.txt
d371dfca2b0047da03745d65f980e54d42dd368a81a66bc20ba82b55fd664506

$ ROOT=$(merkle root leaves.txt)
$ merkle prove -index 2 leaves.txt > proof.json

$ merkle verify -root "$ROOT" -leaf carol -proof proof.json
OK: "carol" is leaf 2 of 5

$ merkle verify -root "$ROOT" -leaf mallory -proof proof.json
merkle: invalid proof: computed root d320ffdccb10ba0d1c5e0bd33a083feff520750a6f36f1f583012c9827289dab, want d371dfca2b0047da03745d65f980e54d42dd368a81a66bc20ba82b55fd664506
```

When `-proof` is omitted, `verify` reads the proof from standard input, so
`prove` and `verify` can be piped together.

`verify` exits with status 0 for a valid proof, 1 for an invalid one, and
2 for a usage error, so it can be used in scripts.

## How it works

Leaves are paired from left to right. When a level has an odd number of
nodes, the last one moves up a level unchanged. With five leaves:

```
              root
            /      \
        n0123       l4
       /     \
    n01       n23
   /   \     /   \
  l0   l1   l2   l3
```

Hashes are computed as in RFC 6962, with one-byte domain-separation
prefixes:

```
leaf hash  = H(0x00 || data)
node hash  = H(0x01 || left || right)
empty tree = H("")
```

Building the tree bottom-up this way gives exactly the recursive Merkle Tree
Hash of RFC 6962, where the left subtree is always the largest complete tree
of 2^k leaves.

**Why the prefixes matter.** Without them, the 64-byte value
`hash(l0) || hash(l1)` would hash to the same value as the parent of `l0`
and `l1`. An attacker could then present that interior node as a leaf and
"prove" a value that was never inserted. The prefixes make leaf and node
hashes come from different inputs, which closes this attack.

**Proofs.** An inclusion proof is the list of sibling hashes from a leaf to
the root (the audit path). Nodes that moved up without a sibling add
nothing, so the proof for leaf 4 of 5 above is a single hash, `n0123`. The
verifier does not need a left/right flag for each hash: it derives each
sibling's side from the leaf index and tree size, and rejects proofs of the
wrong length.

**Storage.** The tree keeps every level of hashes in memory, about 2n hashes
for n leaves. That gives O(1) roots and O(log n) proofs, appends and updates.

| Operation | Time |
| --- | --- |
| `New` | O(n) |
| `Append` | O(log n) amortised |
| `Update` | O(log n) |
| `Prove` | O(log n) |
| `Verify` | O(log n) |
| `Root` | O(1) |

## Benchmarks

`make bench` on an Intel Xeon @ 2.10 GHz (2 vCPU), Go 1.24, SHA-256:

| Benchmark | Leaves | Time/op | Allocs/op |
| --- | ---: | ---: | ---: |
| `New` | 1,024 | 354 µs | 2,065 |
| `New` | 65,536 | 25.0 ms | 131,099 |
| `Append` | growing | 2.4 µs | 10 |
| `Update` | 65,536 | 3.3 µs | 17 |
| `Prove` | 65,536 | 465 ns | 2 |
| `Verify` | 65,536 | 3.6 µs | 19 |

Hashing accounts for nearly all of the cost; `New` computes about 2n
SHA-256 digests.

## Development

```sh
make test    # go test with the race detector
make cover   # coverage report
make bench   # benchmarks
make fuzz    # run each fuzz target for 30s
make lint    # gofmt, go vet and staticcheck
make build   # build bin/merkle
```

### Project layout

```
.
├── doc.go          package overview
├── hasher.go       Hasher interface and the RFC 6962 hasher
├── tree.go         Tree: construction, Append, Update, Prove
├── proof.go        Proof, verification and JSON encoding
├── *_test.go       unit, reference, fuzz and example tests, benchmarks
└── cmd/merkle/     command-line tool
```

## References

- [RFC 6962][rfc6962], Certificate Transparency, Section 2.1: Merkle Hash Trees
- [RFC 9162][rfc9162], Certificate Transparency Version 2.0, Section 2.1.3: verifying inclusion proofs

## License

[MIT](LICENSE)

[rfc6962]: https://www.rfc-editor.org/rfc/rfc6962#section-2.1
[rfc9162]: https://www.rfc-editor.org/rfc/rfc9162#section-2.1.3.2
[godoc]: https://pkg.go.dev/github.com/hridambasu/merkle-tree-go
