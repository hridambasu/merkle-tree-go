package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	leaves = "alice\nbob\ncarol\ndave\neve\n"
	root   = "d371dfca2b0047da03745d65f980e54d42dd368a81a66bc20ba82b55fd664506"
)

type result struct {
	code           int
	stdout, stderr string
}

func cli(stdin string, args ...string) result {
	var stdout, stderr bytes.Buffer
	code := run(args, strings.NewReader(stdin), &stdout, &stderr)
	return result{code, stdout.String(), stderr.String()}
}

func TestRoot(t *testing.T) {
	file := filepath.Join(t.TempDir(), "leaves.txt")
	if err := os.WriteFile(file, []byte(leaves), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]result{
		"stdin": cli(leaves, "root"),
		"dash":  cli(leaves, "root", "-"),
		"file":  cli("", "root", file),
		"crlf":  cli(strings.ReplaceAll(leaves, "\n", "\r\n"), "root"),
	} {
		if r.code != exitOK || r.stdout != root+"\n" {
			t.Errorf("%s: got code %d, stdout %q, stderr %q", name, r.code, r.stdout, r.stderr)
		}
	}
}

func TestRootEmptyInput(t *testing.T) {
	r := cli("", "root")
	want := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
	if r.code != exitOK || r.stdout != want {
		t.Errorf("got code %d, stdout %q", r.code, r.stdout)
	}
}

func TestProveAndVerify(t *testing.T) {
	for i, leaf := range strings.Fields(leaves) {
		p := cli(leaves, "prove", "-index", string(rune('0'+i)))
		if p.code != exitOK {
			t.Fatalf("prove %d: code %d, stderr %q", i, p.code, p.stderr)
		}

		v := cli(p.stdout, "verify", "-root", root, "-leaf", leaf)
		if v.code != exitOK || !strings.HasPrefix(v.stdout, "OK:") {
			t.Errorf("verify %q: code %d, stdout %q, stderr %q", leaf, v.code, v.stdout, v.stderr)
		}

		bad := cli(p.stdout, "verify", "-root", root, "-leaf", "mallory")
		if bad.code != exitInvalid || !strings.Contains(bad.stderr, "invalid proof") {
			t.Errorf("verify mallory: code %d, stderr %q", bad.code, bad.stderr)
		}
		if strings.Contains(bad.stderr, "merkle: merkle:") {
			t.Errorf("error prefix repeated: %q", bad.stderr)
		}
	}
}

func TestVerifyProofFile(t *testing.T) {
	p := cli(leaves, "prove", "-index", "4")
	file := filepath.Join(t.TempDir(), "proof.json")
	if err := os.WriteFile(file, []byte(p.stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	v := cli("", "verify", "-root", root, "-leaf", "eve", "-proof", file)
	if v.code != exitOK {
		t.Errorf("code %d, stderr %q", v.code, v.stderr)
	}
}

func TestErrors(t *testing.T) {
	proof := cli(leaves, "prove", "-index", "0").stdout
	for _, tc := range []struct {
		name  string
		stdin string
		args  []string
		code  int
	}{
		{"no command", "", nil, exitUsage},
		{"unknown command", "", []string{"plant"}, exitUsage},
		{"unknown flag", leaves, []string{"prove", "-nope"}, exitUsage},
		{"missing index", leaves, []string{"prove"}, exitUsage},
		{"negative index", leaves, []string{"prove", "-index", "-3"}, exitUsage},
		{"index too large", leaves, []string{"prove", "-index", "5"}, exitInvalid},
		{"two files", "", []string{"root", "a", "b"}, exitUsage},
		{"missing file", "", []string{"root", filepath.Join(t.TempDir(), "none")}, exitInvalid},
		{"missing root", proof, []string{"verify", "-leaf", "alice"}, exitUsage},
		{"missing leaf", proof, []string{"verify", "-root", root}, exitUsage},
		{"bad root hex", proof, []string{"verify", "-root", "xyz", "-leaf", "alice"}, exitUsage},
		{"extra argument", proof, []string{"verify", "-root", root, "-leaf", "alice", "x"}, exitUsage},
		{"bad proof json", "{", []string{"verify", "-root", root, "-leaf", "alice"}, exitInvalid},
		{"wrong root", proof, []string{"verify", "-root", strings.Repeat("00", 32), "-leaf", "alice"}, exitInvalid},
	} {
		r := cli(tc.stdin, tc.args...)
		if r.code != tc.code {
			t.Errorf("%s: code %d, want %d (stderr %q)", tc.name, r.code, tc.code, r.stderr)
		}
		if r.stderr == "" {
			t.Errorf("%s: no message on stderr", tc.name)
		}
	}
}

func TestHelp(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}} {
		r := cli("", args...)
		if r.code != exitOK || !strings.Contains(r.stdout, "Usage:") {
			t.Errorf("%v: code %d, stdout %q", args, r.code, r.stdout)
		}
	}
	if r := cli("", "prove", "-h"); r.code != exitOK || !strings.Contains(r.stderr, "-index") {
		t.Errorf("prove -h: code %d, stderr %q", r.code, r.stderr)
	}
}
