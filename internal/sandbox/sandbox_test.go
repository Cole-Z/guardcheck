package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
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

func TestCompareSortsPathsDeterministically(t *testing.T) {
	before := Snapshot{
		"z.txt": {Hash: "1"},
		"a.txt": {Hash: "1"},
		"m.txt": {Hash: "old"},
	}
	after := Snapshot{
		"a.txt": {Hash: "1"},
		"m.txt": {Hash: "new"},
		"b.txt": {Hash: "2"},
		"c.txt": {Hash: "3"},
	}
	diff := Compare(before, after)
	wantCreated := []string{"b.txt", "c.txt"}
	wantModified := []string{"m.txt"}
	wantDeleted := []string{"z.txt"}
	if !reflect.DeepEqual(diff.Created, wantCreated) {
		t.Fatalf("created = %v want %v", diff.Created, wantCreated)
	}
	if !reflect.DeepEqual(diff.Modified, wantModified) {
		t.Fatalf("modified = %v want %v", diff.Modified, wantModified)
	}
	if !reflect.DeepEqual(diff.Deleted, wantDeleted) {
		t.Fatalf("deleted = %v want %v", diff.Deleted, wantDeleted)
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
