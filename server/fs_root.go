package server

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
)

// Filesystem confinement helpers built on Go's os.Root. Every path handed to an
// os.Root method is rooted at a directory the server chose, so "..", absolute
// paths and symlinks cannot escape it. The helpers additionally reject symlinks
// at every component and non-regular files, which os.Root would otherwise follow
// when they stay inside the tree.

// cleanRootPath validates a caller-supplied relative path for use with os.Root.
func cleanRootPath(relPath string) (string, error) {
	if strings.IndexByte(relPath, 0) >= 0 {
		return "", fmt.Errorf("path contains a NUL byte")
	}
	relPath = strings.TrimSpace(relPath)
	if relPath == "" {
		return "", fmt.Errorf("empty path")
	}
	if strings.Contains(relPath, `\`) {
		return "", fmt.Errorf("path must use forward slashes")
	}
	relPath = filepath.ToSlash(relPath)
	if strings.HasPrefix(relPath, "/") || filepath.IsAbs(relPath) {
		return "", fmt.Errorf("absolute path is not allowed: %s", relPath)
	}
	for _, part := range strings.Split(relPath, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("illegal path component in %q", relPath)
		}
	}
	return path.Clean(relPath), nil
}

// OpenRegularReadOnly opens relPath inside root for reading. It rejects empty or
// traversal paths, symlinked parents, symlinks, FIFOs, sockets and devices, and
// verifies the opened file is the same inode that was inspected.
func OpenRegularReadOnly(root *os.Root, relPath string) (*os.File, os.FileInfo, error) {
	rel, err := cleanRootPath(relPath)
	if err != nil {
		return nil, nil, err
	}
	if err := validateExistingPath(root, rel); err != nil {
		return nil, nil, err
	}
	listed, err := root.Lstat(rel)
	if err != nil {
		return nil, nil, err
	}
	if listed.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("symlink is not allowed: %s", rel)
	}
	if !listed.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("not a regular file: %s", rel)
	}
	file, err := root.OpenFile(rel, os.O_RDONLY|noFollowFlag, 0)
	if err != nil {
		return nil, nil, err
	}
	opened, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(listed, opened) {
		_ = file.Close()
		return nil, nil, fmt.Errorf("file changed while opening: %s", rel)
	}
	return file, opened, nil
}

// CreateExclusive creates a new regular file inside root without ever replacing
// an existing file or following a dangling symlink. Missing parent directories
// are created only after each existing component is verified to be a real dir.
func CreateExclusive(root *os.Root, relPath string, mode os.FileMode) (*os.File, error) {
	rel, err := cleanRootPath(relPath)
	if err != nil {
		return nil, err
	}
	if err := ensureParentDirectories(root, rel); err != nil {
		return nil, err
	}
	file, err := root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY|noFollowFlag, mode.Perm())
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, fmt.Errorf("created path is not a regular file: %s", rel)
	}
	return file, nil
}

// TightenTreePermissions walks rootDir/subDir without following symlinks and
// clamps directory permissions to 0700 and regular files to 0600. Symlinks,
// hardlinked files (nlink > 1) and non-regular entries are refused so a planted
// link can never be chmodded through.
func TightenTreePermissions(rootDir, subDir string) error {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return err
	}
	defer root.Close()

	rel := "."
	if strings.TrimSpace(subDir) != "" {
		rel, err = cleanRootPath(subDir)
		if err != nil {
			return err
		}
	}
	info, err := root.Lstat(rel)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink: %s", rel)
	}
	if info.IsDir() {
		return tightenDirectory(root, rel, info)
	}
	return tightenRegularFile(root, rel, info)
}

func validateExistingPath(root *os.Root, rel string) error {
	parts := strings.Split(rel, "/")
	current := ""
	for index, part := range parts {
		current = path.Join(current, part)
		info, err := root.Lstat(current)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink is not allowed: %s", current)
		}
		if index < len(parts)-1 && !info.IsDir() {
			return fmt.Errorf("parent is not a directory: %s", current)
		}
	}
	return nil
}

func ensureParentDirectories(root *os.Root, rel string) error {
	parent := path.Dir(rel)
	if parent == "." {
		return nil
	}
	current := ""
	for _, part := range strings.Split(parent, "/") {
		current = path.Join(current, part)
		info, err := root.Lstat(current)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("symlink is not allowed: %s", current)
			}
			if !info.IsDir() {
				return fmt.Errorf("parent is not a directory: %s", current)
			}
			continue
		}
		if !os.IsNotExist(err) {
			return err
		}
		if err := root.Mkdir(current, 0o755); err != nil {
			return err
		}
	}
	return nil
}

func tightenDirectory(root *os.Root, rel string, listed os.FileInfo) error {
	directory, err := root.OpenFile(rel, os.O_RDONLY|noFollowFlag, 0)
	if err != nil {
		return err
	}
	defer directory.Close()
	opened, err := directory.Stat()
	if err != nil {
		return err
	}
	if !opened.IsDir() || !os.SameFile(listed, opened) {
		return fmt.Errorf("directory changed while opening: %s", rel)
	}
	if err := directory.Chmod(opened.Mode().Perm() & 0o700); err != nil {
		return err
	}
	entries, err := directory.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		child := path.Join(rel, entry.Name())
		childInfo, err := root.Lstat(child)
		if err != nil {
			return err
		}
		if childInfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink: %s", child)
		}
		if childInfo.IsDir() {
			if err := tightenDirectory(root, child, childInfo); err != nil {
				return err
			}
			continue
		}
		if err := tightenRegularFile(root, child, childInfo); err != nil {
			return err
		}
	}
	return nil
}

func tightenRegularFile(root *os.Root, rel string, listed os.FileInfo) error {
	if !listed.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular file: %s", rel)
	}
	if hardLinkCount(listed) > 1 {
		return fmt.Errorf("refusing hardlinked file: %s", rel)
	}
	file, err := root.OpenFile(rel, os.O_RDONLY|noFollowFlag, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(listed, opened) {
		return fmt.Errorf("file changed while opening: %s", rel)
	}
	if hardLinkCount(opened) > 1 {
		return fmt.Errorf("refusing hardlinked file: %s", rel)
	}
	return file.Chmod(opened.Mode().Perm() & 0o600)
}

// hardLinkCount reads the platform link count through reflection so this file
// keeps compiling on Windows (where syscall.Stat_t has no Nlink field).
func hardLinkCount(info os.FileInfo) uint64 {
	value := reflect.ValueOf(info.Sys())
	if value.Kind() == reflect.Ptr {
		value = value.Elem()
	}
	if value.Kind() != reflect.Struct {
		return 1
	}
	field := value.FieldByName("Nlink")
	switch field.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return field.Uint()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return uint64(field.Int())
	}
	return 1
}
