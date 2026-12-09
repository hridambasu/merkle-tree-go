// Command merkle computes Merkle roots and creates and checks inclusion
// proofs from the command line.
//
// Leaves are read one per line, without the line ending, from a file or from
// standard input:
//
//	merkle root   [FILE]
//	merkle prove  -index N [FILE]
//	merkle verify -root HEX -leaf DATA [-proof FILE]
//
// prove writes the proof as JSON. verify reads the proof from FILE, or from
// standard input when -proof is omitted, and exits with status 1 if the
// proof is invalid.
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	merkle "github.com/hridambasu/merkle-tree-go"
)

const usage = `merkle computes Merkle roots and inclusion proofs (RFC 6962, SHA-256).

Usage:
  merkle root   [FILE]                              print the root of the leaves
  merkle prove  -index N [FILE]                     print a JSON proof for leaf N
  merkle verify -root HEX -leaf DATA [-proof FILE]  check a JSON proof

Leaves are read one per line from FILE, or from standard input when FILE is
omitted or "-". The proof for verify is read from standard input when -proof
is omitted.
`

// Exit statuses.
const (
	exitOK      = 0
	exitInvalid = 1 // the proof did not verify, or an operation failed
	exitUsage   = 2
)

// maxLine is the longest leaf, in bytes, that the command accepts.
const maxLine = 16 << 20

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// usageError reports invalid command-line arguments.
type usageError string

func (e usageError) Error() string { return string(e) }

func usagef(format string, args ...any) error {
	return usageError(fmt.Sprintf(format, args...))
}

// errFlags reports flags that the flag package rejected and has already
// described on stderr.
var errFlags = errors.New("invalid flags")

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}

	var err error
	switch cmd, rest := args[0], args[1:]; cmd {
	case "root":
		err = runRoot(rest, stdin, stdout, stderr)
	case "prove":
		err = runProve(rest, stdin, stdout, stderr)
	case "verify":
		err = runVerify(rest, stdin, stdout, stderr)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	default:
		fmt.Fprintf(stderr, "merkle: unknown command %q\n\n%s", cmd, usage)
		return exitUsage
	}

	var ue usageError
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.Is(err, errFlags):
		return exitUsage
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "merkle: %s\nRun 'merkle help' for usage.\n", ue)
		return exitUsage
	default:
		// Errors from the merkle package already carry the prefix.
		fmt.Fprintf(stderr, "merkle: %s\n", strings.TrimPrefix(err.Error(), "merkle: "))
		return exitInvalid
	}
}

func runRoot(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlagSet("root", "[FILE]", stderr)
	if err := parse(fs, args); err != nil {
		return err
	}
	tree, err := readTree(fs, stdin)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%x\n", tree.Root())
	return nil
}

func runProve(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlagSet("prove", "-index N [FILE]", stderr)
	index := fs.Int("index", -1, "index of the leaf to prove, counting from 0")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *index < 0 {
		return usagef("prove needs -index N with N >= 0")
	}
	tree, err := readTree(fs, stdin)
	if err != nil {
		return err
	}
	proof, err := tree.Prove(*index)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(proof, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s\n", b)
	return nil
}

func runVerify(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlagSet("verify", "-root HEX -leaf DATA [-proof FILE]", stderr)
	rootHex := fs.String("root", "", "expected root, hex-encoded")
	leaf := fs.String("leaf", "", "data of the leaf to check")
	proofFile := fs.String("proof", "-", `file holding the JSON proof, or "-" for standard input`)
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usagef("verify takes no arguments, got %q", fs.Args())
	}
	if *rootHex == "" {
		return usagef("verify needs -root")
	}
	if !isSet(fs, "leaf") {
		return usagef("verify needs -leaf")
	}
	root, err := hex.DecodeString(strings.TrimSpace(*rootHex))
	if err != nil {
		return usagef("-root is not valid hex: %v", err)
	}

	r, closeFn, err := open(*proofFile, stdin)
	if err != nil {
		return err
	}
	defer closeFn()
	var proof merkle.Proof
	if err := json.NewDecoder(r).Decode(&proof); err != nil {
		return fmt.Errorf("reading proof: %w", err)
	}

	if err := merkle.Verify(root, []byte(*leaf), proof); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "OK: %q is leaf %d of %d\n", *leaf, proof.Index, proof.TreeSize)
	return nil
}

func newFlagSet(name, args string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: merkle %s %s\n", name, args)
		fs.PrintDefaults()
	}
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errFlags
	}
	return nil
}

func isSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// readTree builds a tree from the leaves in the file named by the flag set's
// only argument, or from stdin.
func readTree(fs *flag.FlagSet, stdin io.Reader) (*merkle.Tree, error) {
	if fs.NArg() > 1 {
		return nil, usagef("expected at most one FILE, got %d", fs.NArg())
	}
	r, closeFn, err := open(fs.Arg(0), stdin)
	if err != nil {
		return nil, err
	}
	defer closeFn()

	tree := merkle.New(nil)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), maxLine)
	for sc.Scan() {
		tree.Append(sc.Bytes())
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading leaves: %w", err)
	}
	return tree, nil
}

// open returns a reader for the named file, or stdin for "" and "-".
func open(name string, stdin io.Reader) (io.Reader, func(), error) {
	if name == "" || name == "-" {
		return stdin, func() {}, nil
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, nil, err
	}
	return f, func() { f.Close() }, nil
}
