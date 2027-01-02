package server

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Workspace file manager — browse / view / edit / download / upload / delete the
// shared work dir (s.m.dir), where all agents write their artifacts. Every path is
// resolved through os.OpenRoot and every component is checked for symlinks, so
// traversal and symlink escapes fail closed. Internal capture/index/blob/archive/
// key material is never reachable through this API.

const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB: files bigger than this aren't inlined for view/edit (download instead)
	maxWorkspaceWrite  = 4 << 20   // 4 MiB: JSON body cap for inline text edits
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

var protectedWorkspaceRoots = []string{
	"_ca", "_index", "_blobs", "_delete_staging", "archives", "keys", "pb_data",
}

func isProtectedWorkspacePath(clean string) bool {
	clean = "/" + strings.TrimPrefix(clean, "/")
	if clean == "/traffic/_ca" || strings.HasPrefix(clean, "/traffic/_ca/") {
		return true
	}
	for _, root := range protectedWorkspaceRoots {
		prefix := "/" + root
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	for _, segment := range strings.Split(strings.TrimPrefix(clean, "/"), "/") {
		if strings.HasPrefix(segment, ".delete-staging-") {
			return true
		}
	}
	return false
}

func isWithinDir(target, base string) bool {
	return target == base || strings.HasPrefix(target, base+string(os.PathSeparator))
}

// wsResolve maps a user-supplied relative path to an absolute path INSIDE the work
// dir. It rejects lexical traversal, every symlink component, protected internal
// paths, and non-regular files (FIFOs, sockets, devices) so a read cannot block or
// escape. A missing final component is allowed so writes and mkdirs can create it.
func (s *Server) wsResolve(rel string) (string, bool) {
	base := filepath.Clean(s.m.dir)
	rel = strings.TrimSpace(rel)
	rel = strings.TrimPrefix(rel, "/")
	clean := path.Clean("/" + rel)
	if isProtectedWorkspacePath(clean) {
		return "", false
	}

	root, err := os.OpenRoot(base)
	if err != nil {
		return "", false
	}
	defer root.Close()

	rootRel := strings.TrimPrefix(clean, "/")
	if rootRel == "" {
		rootRel = "."
	}
	if err := validateWorkspaceTarget(root, rootRel); err != nil {
		return "", false
	}
	return filepath.Join(base, filepath.FromSlash(rootRel)), true
}

func validateWorkspaceTarget(root *os.Root, rel string) error {
	if rel == "." {
		return nil
	}
	if strings.Contains(rel, "..") {
		return fmt.Errorf("traversal is not allowed")
	}
	parts := strings.Split(rel, "/")
	current := ""
	for index, part := range parts {
		if part == "" || part == "." {
			return fmt.Errorf("illegal path component")
		}
		current = path.Join(current, part)
		info, err := root.Lstat(current)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink is not allowed: %s", current)
		}
		last := index == len(parts)-1
		if !last && !info.IsDir() {
			return fmt.Errorf("parent is not a directory: %s", current)
		}
		if last && !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("not a regular file: %s", current)
		}
	}
	return nil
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
