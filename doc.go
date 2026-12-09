// Package merkle implements a binary Merkle tree with inclusion proofs.
//
// The tree uses the hashing scheme of RFC 6962 (Certificate Transparency),
// so its roots and proofs interoperate with other implementations of that
// specification. Leaves and interior nodes are hashed with distinct
// one-byte prefixes, which prevents an interior node from being passed off
// as a leaf (a second-preimage attack):
//
//	leaf hash = H(0x00 || data)
//	node hash = H(0x01 || left || right)
//
// Leaves are paired from left to right. When a level has an odd number of
// nodes, the last node has no sibling and moves up to the next level
// unchanged. A tree with five leaves therefore has this shape:
//
//	            root
//	          /      \
//	      n0123       l4
//	     /     \
//	  n01       n23
//	 /   \     /   \
//	l0   l1   l2   l3
//
// An inclusion proof for a leaf lists the sibling hashes on the path from
// that leaf to the root. A verifier who trusts only the root recomputes the
// path from the leaf data, using the leaf index and tree size to decide on
// which side each sibling sits, as specified in RFC 9162, Section 2.1.3.2.
// Because the index and size take part in verification, a proof cannot be
// replayed for a different position in the tree.
//
// A Tree keeps every node hash in memory (about 2n hashes for n leaves) and
// never retains leaf data. Appending or updating a leaf rehashes only the
// path from that leaf to the root, in O(log n) time.
package merkle
