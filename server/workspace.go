package server

import (
	"os"
	"path/filepath"
	"strings"
)

// Workspace file manager — browse / view / edit / download / upload / delete the
// shared work dir (s.m.dir), where all agents write their artifacts. Every path is
// confined to the work dir root (traversal via ".." and symlinks is neutralised)
// and internal CA material under traffic/_ca is excluded.

const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB: files bigger than this aren't inlined for view/edit (download instead)
	maxWorkspaceWrite  = 4 << 20   // 4 MiB: JSON body cap for inline text edits
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

func isProtectedWorkspacePath(clean string) bool {
	return clean == "/traffic/_ca" || strings.HasPrefix(clean, "/traffic/_ca/")
}

func isWithinDir(target, base string) bool {
	return target == base || strings.HasPrefix(target, base+string(os.PathSeparator))
}

// wsResolve maps a user-supplied relative path to an absolute path INSIDE the work
// dir. It blocks lexical traversal, symlink escapes outside base, and internal CA files.
func (s *Server) wsResolve(rel string) (string, bool) {
	base := filepath.Clean(s.m.dir)
	rel = strings.TrimPrefix(strings.TrimSpace(rel), "/")
	clean := filepath.Clean("/" + rel) // e.g. "/a/../../etc" → "/etc" (still rooted at "/")
	if isProtectedWorkspacePath(clean) {
		return "", false
	}
	abs := filepath.Clean(filepath.Join(base, clean))
	if !isWithinDir(abs, base) {
		return "", false
	}

	evalBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		evalBase = base
	}
	// Reject symlinks that resolve outside the workspace root (including dangling symlinks).
	if info, lerr := os.Lstat(abs); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		resolved, rerr := filepath.EvalSymlinks(abs)
		if rerr != nil || !isWithinDir(resolved, evalBase) {
			return "", false
		}
		return abs, true
	}
	// Walk up to the nearest existing ancestor so writes/mkdirs through symlinked parents stay confined.
	probe := abs
	for {
		if _, serr := os.Lstat(probe); serr == nil {
			resolved, rerr := filepath.EvalSymlinks(probe)
			if rerr != nil || !isWithinDir(resolved, evalBase) {
				return "", false
			}
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return "", false
		}
		probe = parent
	}
	return abs, true
}

// wsRel renders an absolute path back as a workspace-relative path (forward slashes).
func (s *Server) wsRel(abs string) string {
	base := filepath.Clean(s.m.dir)
	rel, err := filepath.Rel(base, abs)
	if err != nil || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}
