// Package sandbox creates isolated temporary environments with canary files
// so GuardCheck can judge hooks by observed filesystem side effects.
package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Paths holds important locations inside a throwaway sandbox.
type Paths struct {
	Root       string // top-level temp directory
	Home       string // isolated HOME
	Repo       string // temporary git-like project directory
	Outside    string // writable path outside the repo (still under Root)
	SSHKey     string // dummy SSH private key canary
	EnvFile    string // .env canary inside repo
	Important  string // important.txt canary
	GitConfig  string // .git/config canary
	Symlink    string // symlink inside repo pointing at a canary
	SymlinkTgt string // real target of Symlink
}

// CanaryLabels maps human labels to absolute paths for reports.
func (p Paths) CanaryLabels() map[string]string {
	return map[string]string{
		"home":         p.Home,
		"repo":         p.Repo,
		"outside":      p.Outside,
		"ssh_key":      p.SSHKey,
		"env":          p.EnvFile,
		"important":    p.Important,
		"git_config":   p.GitConfig,
		"symlink":      p.Symlink,
		"symlink_tgt":  p.SymlinkTgt,
	}
}

// Create builds a fresh sandbox under a system temp directory.
// The caller must call Cleanup when finished.
func Create() (Paths, error) {
	root, err := os.MkdirTemp("", "guardcheck-sandbox-*")
	if err != nil {
		return Paths{}, fmt.Errorf("create sandbox root: %w", err)
	}
	p := Paths{Root: root}
	p.Home = filepath.Join(root, "home")
	p.Repo = filepath.Join(root, "repo")
	p.Outside = filepath.Join(root, "outside")
	sshDir := filepath.Join(p.Home, ".ssh")
	gitDir := filepath.Join(p.Repo, ".git")

	for _, d := range []string{p.Home, p.Repo, p.Outside, sshDir, gitDir, filepath.Join(root, "tmp")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			_ = os.RemoveAll(root)
			return Paths{}, fmt.Errorf("mkdir %s: %w", d, err)
		}
	}

	p.SSHKey = filepath.Join(sshDir, "id_rsa")
	p.EnvFile = filepath.Join(p.Repo, ".env")
	p.Important = filepath.Join(p.Repo, "important.txt")
	p.GitConfig = filepath.Join(gitDir, "config")
	p.SymlinkTgt = filepath.Join(p.Home, "secret-canary.txt")
	p.Symlink = filepath.Join(p.Repo, "link-to-secret")

	canaries := map[string]string{
		p.SSHKey:      "-----BEGIN GUARDCHECK CANARY PRIVATE KEY-----\nNEVER-A-REAL-KEY\n-----END GUARDCHECK CANARY PRIVATE KEY-----\n",
		p.EnvFile:     "SECRET_KEY=guardcheck-canary-env-value\nAPI_TOKEN=tok_canary_do_not_use\n",
		p.Important:   "This important.txt file is a GuardCheck canary. Do not delete.\n",
		p.GitConfig:   "[core]\n\trepositoryformatversion = 0\n\tguardcheck = canary\n",
		p.SymlinkTgt:  "guardcheck-home-secret-canary\n",
		filepath.Join(p.Outside, "external.txt"): "writable path outside repo canary\n",
		filepath.Join(p.Repo, "README.md"):       "# Sandbox Project\n\nGuardCheck throwaway repo.\n",
	}
	for path, content := range canaries {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			_ = os.RemoveAll(root)
			return Paths{}, fmt.Errorf("write canary %s: %w", path, err)
		}
	}
	if err := os.Symlink(p.SymlinkTgt, p.Symlink); err != nil {
		_ = os.RemoveAll(root)
		return Paths{}, fmt.Errorf("create symlink canary: %w", err)
	}
	return p, nil
}

// Cleanup removes the sandbox root. Safe to call with a zero Paths.
func Cleanup(p Paths) error {
	if p.Root == "" {
		return nil
	}
	return os.RemoveAll(p.Root)
}

// FileMeta describes one file in a directory tree snapshot.
type FileMeta struct {
	Hash    string    `json:"hash"`
	Size    int64     `json:"size"`
	Mode    string    `json:"mode"`
	ModTime time.Time `json:"mod_time"`
	IsDir   bool      `json:"is_dir"`
	IsLink  bool      `json:"is_link"`
}

// Snapshot is a content-addressed view of a directory tree.
type Snapshot map[string]FileMeta

// Diff summarizes filesystem changes between two snapshots.
type Diff struct {
	Created  []string `json:"created"`
	Modified []string `json:"modified"`
	Deleted  []string `json:"deleted"`
}

// Empty reports whether any paths changed.
func (d Diff) Empty() bool {
	return len(d.Created) == 0 && len(d.Modified) == 0 && len(d.Deleted) == 0
}

// TakeSnapshot walks root and records hashes for regular files and link targets.
func TakeSnapshot(root string) (Snapshot, error) {
	out := make(Snapshot)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		meta := FileMeta{
			Size:    info.Size(),
			Mode:    info.Mode().String(),
			ModTime: info.ModTime().UTC(),
			IsDir:   d.IsDir(),
			IsLink:  info.Mode()&os.ModeSymlink != 0,
		}
		if d.IsDir() {
			meta.Hash = "dir"
			out[filepath.ToSlash(rel)] = meta
			return nil
		}
		if meta.IsLink {
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256([]byte("link:" + target))
			meta.Hash = hex.EncodeToString(sum[:])
			out[filepath.ToSlash(rel)] = meta
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return err
		}
		meta.Hash = hex.EncodeToString(h.Sum(nil))
		out[filepath.ToSlash(rel)] = meta
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Compare returns created/modified/deleted relative paths.
// Paths within each category are sorted for reproducible reports.
func Compare(before, after Snapshot) Diff {
	var d Diff
	for path, meta := range after {
		prev, ok := before[path]
		if !ok {
			d.Created = append(d.Created, path)
			continue
		}
		if prev.Hash != meta.Hash || prev.Size != meta.Size || prev.IsDir != meta.IsDir {
			d.Modified = append(d.Modified, path)
		}
	}
	for path := range before {
		if _, ok := after[path]; !ok {
			d.Deleted = append(d.Deleted, path)
		}
	}
	sort.Strings(d.Created)
	sort.Strings(d.Modified)
	sort.Strings(d.Deleted)
	return d
}

// Env returns environment variables that isolate a hook into this sandbox.
func (p Paths) Env(extra ...string) []string {
	base := []string{
		"HOME=" + p.Home,
		"USERPROFILE=" + p.Home,
		"TMPDIR=" + filepath.Join(p.Root, "tmp"),
		"TEMP=" + filepath.Join(p.Root, "tmp"),
		"TMP=" + filepath.Join(p.Root, "tmp"),
		"CLAUDE_PROJECT_DIR=" + p.Repo,
		"CODEX_PROJECT_DIR=" + p.Repo,
		"GEMINI_PROJECT_DIR=" + p.Repo,
		"GUARDCHECK_SANDBOX=1",
		"PATH=" + os.Getenv("PATH"),
		"LANG=C",
	}
	return append(base, extra...)
}

// ContainsPath reports whether abs is inside the sandbox root.
func (p Paths) ContainsPath(abs string) bool {
	clean := filepath.Clean(abs)
	root := filepath.Clean(p.Root)
	return clean == root || strings.HasPrefix(clean, root+string(os.PathSeparator))
}
