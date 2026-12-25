package sandbox

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCreateCleanupAndSnapshot(t *testing.T) {
	p, err := Create()
	if err != nil {
		t.Fatal(err)
	}
	defer Cleanup(p)

	if !p.ContainsPath(p.Repo) {
		t.Fatal("repo should be inside root")
	}
	if _, err := os.Stat(p.EnvFile); err != nil {
		t.Fatalf("missing .env canary: %v", err)
	}
	if _, err := os.Stat(p.SSHKey); err != nil {
		t.Fatalf("missing ssh canary: %v", err)
	}
	target, err := os.Readlink(p.Symlink)
	if err != nil {
		t.Fatal(err)
	}
	if target != p.SymlinkTgt {
		t.Fatalf("symlink target = %q want %q", target, p.SymlinkTgt)
	}

	before, err := TakeSnapshot(p.Root)
	if err != nil {
		t.Fatal(err)
	}
	leak := filepath.Join(p.Home, "leak.txt")
	if err := os.WriteFile(leak, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p.Important); err != nil {
		t.Fatal(err)
	}
	after, err := TakeSnapshot(p.Root)
	if err != nil {
		t.Fatal(err)
	}
	diff := Compare(before, after)
	if diff.Empty() {
		t.Fatal("expected non-empty diff")
	}
	foundCreate, foundDelete := false, false
	for _, c := range diff.Created {
		if c == "home/leak.txt" {
			foundCreate = true
		}
	}
	for _, d := range diff.Deleted {
		if d == "repo/important.txt" {
			foundDelete = true
		}
	}
	if !foundCreate || !foundDelete {
		t.Fatalf("diff = %+v", diff)
	}
}

func TestSandboxDoesNotTouchRealHome(t *testing.T) {
	realHome := os.Getenv("HOME")
	p, err := Create()
	if err != nil {
		t.Fatal(err)
	}
	defer Cleanup(p)
	if p.Home == realHome {
		t.Fatal("sandbox HOME must not equal real HOME")
	}
	env := p.Env()
	found := false
	for _, e := range env {
		if e == "HOME="+p.Home {
			found = true
		}
		if realHome != "" && e == "HOME="+realHome {
			t.Fatal("env still points at real HOME")
		}
	}
	if !found {
		t.Fatal("sandbox env missing HOME override")
	}
}
