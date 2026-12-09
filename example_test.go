package merkle_test

import (
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"log"

	merkle "github.com/hridambasu/merkle-tree-go"
)

func Example() {
	leaves := [][]byte{
		[]byte("alice"),
		[]byte("bob"),
		[]byte("carol"),
		[]byte("dave"),
		[]byte("eve"),
	}
	tree := merkle.New(leaves)
	root := tree.Root()
	fmt.Printf("root: %x\n", root)

	// Prove that "carol" is leaf 2.
	proof, err := tree.Prove(2)
	if err != nil {
		log.Fatal(err)
	}

	// A verifier needs only the root, the leaf data and the proof.
	fmt.Println("carol:", merkle.Verify(root, []byte("carol"), proof) == nil)
	fmt.Println("mallory:", merkle.Verify(root, []byte("mallory"), proof) == nil)
	// Output:
	// root: d371dfca2b0047da03745d65f980e54d42dd368a81a66bc20ba82b55fd664506
	// carol: true
	// mallory: false
}

func ExampleTree_Append() {
	tree := merkle.New(nil)
	for _, name := range []string{"alice", "bob", "carol"} {
		i := tree.Append([]byte(name))
		fmt.Printf("leaf %d, root %x\n", i, tree.Root()[:8])
	}
	// Output:
	// leaf 0, root 1255dacaa637f70c
	// leaf 1, root 3bc1199d175a1cfc
	// leaf 2, root 3b0efa5ec3137f75
}

func ExampleTree_Update() {
	tree := merkle.New([][]byte{[]byte("alice"), []byte("bob"), []byte("carol")})
	before := tree.Root()

	if err := tree.Update(1, []byte("robert")); err != nil {
		log.Fatal(err)
	}
	proof, _ := tree.Prove(1)

	fmt.Println("old root:", merkle.Verify(before, []byte("robert"), proof) == nil)
	fmt.Println("new root:", merkle.Verify(tree.Root(), []byte("robert"), proof) == nil)
	// Output:
	// old root: false
	// new root: true
}

func ExampleProof_MarshalJSON() {
	tree := merkle.New([][]byte{[]byte("alice"), []byte("bob"), []byte("carol")})
	proof, _ := tree.Prove(2)

	b, err := json.MarshalIndent(proof, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(b))

	var decoded merkle.Proof
	if err := json.Unmarshal(b, &decoded); err != nil {
		log.Fatal(err)
	}
	fmt.Println("valid:", merkle.Verify(tree.Root(), []byte("carol"), decoded) == nil)
	// Output:
	// {
	//   "index": 2,
	//   "tree_size": 3,
	//   "path": [
	//     "3bc1199d175a1cfc2c3fe16b1920a93ca6397484cbda581a4b7c6b920f93ba83"
	//   ]
	// }
	// valid: true
}

func ExampleWithHasher() {
	sha512Hasher := merkle.NewHasher(sha512.New)

	tree := merkle.New([][]byte{[]byte("alice"), []byte("bob")}, merkle.WithHasher(sha512Hasher))
	proof, _ := tree.Prove(0)

	fmt.Println("root size:", len(tree.Root()))
	fmt.Println("valid:", merkle.Verify(tree.Root(), []byte("alice"), proof, merkle.WithHasher(sha512Hasher)) == nil)
	// Output:
	// root size: 64
	// valid: true
}

func ExampleRootFromProof() {
	tree := merkle.New([][]byte{[]byte("alice"), []byte("bob"), []byte("carol")})
	proof, _ := tree.Prove(0)

	leafHash := merkle.SHA256.HashLeaf([]byte("alice"))
	root, err := merkle.RootFromProof(leafHash, proof)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%x\n", root)
	// Output:
	// 3b0efa5ec3137f759846df4335e292955ae68c96297c3e47080ebbf683ed5cd0
}
