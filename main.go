package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
)

type Node struct {
	Left   *Node
	Right  *Node
	Hash   []byte
	Data   []byte
	Parent *Node 
}

type MerkleTree struct {
	Root   *Node
	Leaves []*Node
}

func NewMerkleTree(data [][]byte) *MerkleTree {
	var leaves []*Node
	for _, d := range data {
		leaves = append(leaves, &Node{Data: d, Hash: computeHash(d)})
	}
	return &MerkleTree{Leaves: leaves, Root: buildTree(leaves)}
}

func buildTree(nodes []*Node) *Node {
	if len(nodes) == 0 {
		return nil
	}
	if len(nodes) == 1 {
		return nodes[0]
	}

	var parentNodes []*Node
	for i := 0; i < len(nodes); i += 2 {
		left := nodes[i]
		var right *Node
		if i+1 < len(nodes) {
			right = nodes[i+1]
		}

		parent := &Node{Left: left, Right: right}
		if right != nil {
			parent.Hash = computeHash(append(left.Hash, right.Hash...))
		} else {
			parent.Hash = left.Hash
		}
		left.Parent = parent
		if right != nil {
			right.Parent = parent
		}
		parentNodes = append(parentNodes, parent)
	}
	return buildTree(parentNodes)
}

func computeHash(data []byte) []byte {
	hash := sha256.Sum256(data)
	return hash[:]
}

type ProofStep struct {
	Hash   []byte
	IsLeft bool 
}

func (mt *MerkleTree) GenerateProof(leaf *Node) ([]ProofStep, error) {
	var proof []ProofStep
	for _, node := range mt.Leaves {
		if bytes.Equal(node.Hash, leaf.Hash) {
			for node.Parent != nil {
				if node == node.Parent.Left {
					if node.Parent.Right != nil {
						proof = append(proof, ProofStep{Hash: node.Parent.Right.Hash, IsLeft: false})
					}
				} else {
					proof = append(proof, ProofStep{Hash: node.Parent.Left.Hash, IsLeft: true})
				}
				node = node.Parent
			}
			return proof, nil
		}
	}
	return nil, errors.New("leaf not found in the tree")
}

func VerifyProof(leafHash []byte, proof []ProofStep, rootHash []byte) bool {
	hash := leafHash
	for _, step := range proof {
		if step.IsLeft {
			hash = computeHash(append(step.Hash, hash...))
		} else {
			hash = computeHash(append(hash, step.Hash...))
		}
	}
	return bytes.Equal(hash, rootHash)
}

func (mt *MerkleTree) InsertLeaf(data []byte) {
	newLeaf := &Node{Data: data, Hash: computeHash(data)}
	mt.Leaves = append(mt.Leaves, newLeaf)
	mt.Root = buildTree(mt.Leaves)
}

func (mt *MerkleTree) UpdateLeaf(index int, newData []byte) error {
	if index < 0 || index >= len(mt.Leaves) {
		return errors.New("index out of bounds")
	}
	mt.Leaves[index].Data = newData
	mt.Leaves[index].Hash = computeHash(newData)
	mt.Root = buildTree(mt.Leaves)
	return nil
}

func main() {
	data := [][]byte{
		[]byte("Consensys"),
		[]byte("Linea"),
		[]byte("Assignment"),
		[]byte("Given"),
	}

	mt := NewMerkleTree(data)

	fmt.Printf("Initial Merkle Root: %x\n", mt.Root.Hash)

	proof, err := mt.GenerateProof(mt.Leaves[0])
	if err != nil {
		fmt.Println("Error generating proof:", err)
		return
	}

	verified := VerifyProof(mt.Leaves[0].Hash, proof, mt.Root.Hash)
	fmt.Printf("Proof verified for Leaf 1: %v\n", verified)

	mt.InsertLeaf([]byte("Solved"))
	fmt.Printf("New Merkle Root after inserting Leaf 5: %x\n", mt.Root.Hash)

	err = mt.UpdateLeaf(1, []byte("Linea (ZK-EVM)"))
	if err != nil {
		fmt.Println("Error updating leaf:", err)
		return
	}
	fmt.Printf("New Merkle Root after updating Leaf 2: %x\n", mt.Root.Hash)

	proof, err = mt.GenerateProof(mt.Leaves[1]) 
	if err != nil {
		fmt.Println("Error generating proof for updated leaf:", err)
		return
	}
	verified = VerifyProof(mt.Leaves[1].Hash, proof, mt.Root.Hash)
	fmt.Printf("Proof verified for updated Leaf 2: %v\n", verified)

	proof, err = mt.GenerateProof(mt.Leaves[4])
	if err != nil {
		fmt.Println("Error generating proof for new leaf:", err)
		return
	}
	verified = VerifyProof(mt.Leaves[4].Hash, proof, mt.Root.Hash)
	fmt.Printf("Proof verified for new Leaf 5: %v\n", verified)

	mt.InsertLeaf([]byte("Correctly"))
	fmt.Printf("New Merkle Root after inserting Leaf 6: %x\n", mt.Root.Hash)

	proof, err = mt.GenerateProof(mt.Leaves[5])
	if err != nil {
		fmt.Println("Error generating proof for new leaf:", err)
		return
	}
	verified = VerifyProof(mt.Leaves[5].Hash, proof, mt.Root.Hash)
	fmt.Printf("Proof verified for new Leaf 6: %v\n", verified)

	err = mt.UpdateLeaf(2, []byte("Take Home Assignment"))
	if err != nil {
		fmt.Println("Error updating leaf:", err)
		return
	}
	fmt.Printf("New Merkle Root after updating Leaf 3: %x\n", mt.Root.Hash)

	proof, err = mt.GenerateProof(mt.Leaves[2])
	if err != nil {
		fmt.Println("Error generating proof for updated leaf:", err)
		return
	}
	verified = VerifyProof(mt.Leaves[2].Hash, proof, mt.Root.Hash)
	fmt.Printf("Proof verified for updated Leaf 3: %v\n", verified)
}
