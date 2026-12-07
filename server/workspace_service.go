package server

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

var _ api.WorkspaceService = (*workspaceService)(nil)

type workspaceService struct {
	server *Server
}

func newWorkspaceService(server *Server) *workspaceService {
	return &workspaceService{server: server}
}

func (service *workspaceService) List(_ context.Context, relPath string) (api.WorkspaceListResult, error) {
	if service.server == nil || service.server.m == nil {
		return api.WorkspaceListResult{}, &api.ServiceError{Kind: api.ErrUnavailable, Message: "workspace service unavailable"}
	}
	absPath, ok := service.server.wsResolve(relPath)
	if !ok {
		return api.WorkspaceListResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "illegal path"}
	}
	dirInfo, err := os.Stat(absPath)
	if err != nil {
		return api.WorkspaceListResult{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "the path does not exist"}
	}
	if !dirInfo.IsDir() {
		return api.WorkspaceListResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "not a directory"}
	}
	dirEntries, err := os.ReadDir(absPath)
	if err != nil {
		return api.WorkspaceListResult{}, &api.ServiceError{Message: "failed to read directory", Cause: err}
	}

	entries := make([]api.WorkspaceEntry, 0, len(dirEntries))
	for _, entry := range dirEntries {
		entryRelPath := service.server.wsRel(filepath.Join(absPath, entry.Name()))
		if isProtectedWorkspacePath("/" + entryRelPath) {
			continue
		}
		entryInfo, infoErr := entry.Info()
		if infoErr != nil {
			continue
		}
		entries = append(entries, api.WorkspaceEntry{
			Name:  entry.Name(),
			Path:  entryRelPath,
			Dir:   entry.IsDir(),
			Size:  entryInfo.Size(),
			MTime: entryInfo.ModTime().UnixMilli(),
		})
	}
	sort.Slice(entries, func(left, right int) bool {
		if entries[left].Dir != entries[right].Dir {
			return entries[left].Dir
		}
		return strings.ToLower(entries[left].Name) < strings.ToLower(entries[right].Name)
	})
	return api.WorkspaceListResult{
		Path:    service.server.wsRel(absPath),
		Entries: entries,
	}, nil
}

func (service *workspaceService) Read(_ context.Context, relPath string) (api.WorkspaceReadResult, error) {
	if service.server == nil || service.server.m == nil {
		return api.WorkspaceReadResult{}, &api.ServiceError{Kind: api.ErrUnavailable, Message: "workspace service unavailable"}
	}
	absPath, ok := service.server.wsResolve(relPath)
	if !ok {
		return api.WorkspaceReadResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "illegal path"}
	}
	fileInfo, err := os.Stat(absPath)
	if err != nil {
		return api.WorkspaceReadResult{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "the file does not exist"}
	}
	if fileInfo.IsDir() {
		return api.WorkspaceReadResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "it is a directory and cannot be read as a file"}
	}
	rel := service.server.wsRel(absPath)
	if fileInfo.Size() > maxWorkspaceRead {
		return api.WorkspaceReadResult{
			Path:     rel,
			Size:     fileInfo.Size(),
			TooLarge: true,
			Binary:   true,
		}, nil
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return api.WorkspaceReadResult{}, &api.ServiceError{Message: "failed to read file", Cause: err}
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return api.WorkspaceReadResult{
			Path:   rel,
			Size:   fileInfo.Size(),
			Binary: true,
		}, nil
	}
	content := string(data)
	return api.WorkspaceReadResult{
		Path:    rel,
		Size:    fileInfo.Size(),
		Binary:  false,
		Content: &content,
	}, nil
}

func (service *workspaceService) Write(_ context.Context, relPath, content string) (string, error) {
	if service.server == nil || service.server.m == nil {
		return "", &api.ServiceError{Kind: api.ErrUnavailable, Message: "workspace service unavailable"}
	}
	absPath, ok := service.server.wsResolve(relPath)
	if !ok || absPath == filepath.Clean(service.server.m.dir) {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: "illegal path"}
	}
	if fileInfo, err := os.Stat(absPath); err == nil && fileInfo.IsDir() {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: "the target is a directory"}
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return "", &api.ServiceError{Message: "failed to create parent directory", Cause: err}
	}
	if err := os.WriteFile(absPath, []byte(content), 0o644); err != nil {
		return "", &api.ServiceError{Message: "failed to write file", Cause: err}
	}
	return service.server.wsRel(absPath), nil
}

func (service *workspaceService) Mkdir(_ context.Context, relPath string) (string, error) {
	if service.server == nil || service.server.m == nil {
		return "", &api.ServiceError{Kind: api.ErrUnavailable, Message: "workspace service unavailable"}
	}
	absPath, ok := service.server.wsResolve(relPath)
	if !ok || absPath == filepath.Clean(service.server.m.dir) {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: "illegal path"}
	}
	if err := os.MkdirAll(absPath, 0o755); err != nil {
		return "", &api.ServiceError{Message: "failed to create directory", Cause: err}
	}
	return service.server.wsRel(absPath), nil
}

func (service *workspaceService) Delete(_ context.Context, relPath string) error {
	if service.server == nil || service.server.m == nil {
		return &api.ServiceError{Kind: api.ErrUnavailable, Message: "workspace service unavailable"}
	}
	absPath, ok := service.server.wsResolve(relPath)
	if !ok {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "illegal path"}
	}
	if absPath == filepath.Clean(service.server.m.dir) {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "the workspace root directory cannot be deleted"}
	}
	if _, err := os.Stat(absPath); err != nil {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "the path does not exist"}
	}
	if err := os.RemoveAll(absPath); err != nil {
		return &api.ServiceError{Message: "failed to delete path", Cause: err}
	}
	return nil
}

func (service *workspaceService) ResolveDownload(_ context.Context, relPath string) (api.WorkspaceDownload, error) {
	if service.server == nil || service.server.m == nil {
		return api.WorkspaceDownload{}, &api.ServiceError{Kind: api.ErrUnavailable, Message: "workspace service unavailable"}
	}
	absPath, ok := service.server.wsResolve(relPath)
	if !ok {
		return api.WorkspaceDownload{}, &api.ServiceError{Kind: api.ErrValidation, Message: "illegal path"}
	}
	fileInfo, err := os.Stat(absPath)
	if err != nil || fileInfo.IsDir() {
		return api.WorkspaceDownload{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "the file does not exist"}
	}
	return api.WorkspaceDownload{
		AbsPath:  absPath,
		Filename: filepath.Base(absPath),
	}, nil
}

func (service *workspaceService) Upload(_ context.Context, relDir string, readFiles api.UploadReader) (int, error) {
	if service.server == nil || service.server.m == nil {
		return 0, &api.ServiceError{Kind: api.ErrUnavailable, Message: "workspace service unavailable"}
	}
	dirAbs, ok := service.server.wsResolve(relDir)
	if !ok {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "illegal path"}
	}
	if dirInfo, err := os.Stat(dirAbs); err != nil || !dirInfo.IsDir() {
		return 0, &api.ServiceError{Kind: api.ErrValidation, Message: "the target directory does not exist"}
	}
	files, err := readFiles()
	if err != nil {
		return 0, err
	}

	saved := 0
	dirRel := service.server.wsRel(dirAbs)
	for _, uploaded := range files {
		name := filepath.Base(uploaded.Filename)
		if name == "" || name == "." || name == ".." {
			continue
		}
		destAbs, destOK := service.server.wsResolve(filepath.Join(dirRel, name))
		if !destOK {
			continue
		}
		if err := saveUploadedFile(uploaded, destAbs); err != nil {
			return 0, &api.ServiceError{Message: "failed to save upload", Cause: err}
		}
		saved++
	}
	return saved, nil
}

func (service *workspaceService) UploadChat(_ context.Context, scope, id string, readFiles api.UploadReader) ([]api.ChatAttachment, error) {
	if service.server == nil || service.server.m == nil {
		return nil, &api.ServiceError{Kind: api.ErrUnavailable, Message: "workspace service unavailable"}
	}
	var scopeDir string
	taskScoped := false
	switch scope {
	case "task":
		scopeDir = "tasks"
		taskScoped = true
	case "session":
		scopeDir = "sessions"
	case "staging":
		scopeDir = "drafts"
	default:
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "scope must be task / session / staging"}
	}
	if !safeChatID.MatchString(id) {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "illegal id"}
	}
	if taskScoped {
		if service.server.m.ResolveTask(id) == nil {
			return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "task not found"}
		}
		if service.server.engine != nil {
			if !service.server.engine.beginTaskOperation(id) {
				return nil, &api.ServiceError{
					Kind:    api.ErrConflict,
					Message: "the task is being deleted, so an attachment cannot be uploaded",
				}
			}
			defer service.server.engine.decInflight(id)
		}
	}

	uploadDir := filepath.Join(service.server.m.dir, scopeDir, id, "uploads")
	if err := os.MkdirAll(uploadDir, 0o755); err != nil {
		return nil, &api.ServiceError{Message: "failed to create the upload directory", Cause: err}
	}
	files, err := readFiles()
	if err != nil {
		return nil, err
	}

	includeAbs := scopeDir == "drafts"
	attachments := make([]api.ChatAttachment, 0, len(files))
	for _, uploaded := range files {
		name := filepath.Base(uploaded.Filename)
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		destPath := uniqueUploadPath(uploadDir, name)
		if err := saveUploadedFile(uploaded, destPath); err != nil {
			return nil, &api.ServiceError{Message: "failed to save uploaded file", Cause: err}
		}
		baseName := filepath.Base(destPath)
		attachment := api.ChatAttachment{
			Name: baseName,
			Path: "uploads/" + baseName,
			Size: uploaded.Size,
		}
		if includeAbs {
			attachment.Abs = destPath
		}
		attachments = append(attachments, attachment)
	}
	return attachments, nil
}

func saveUploadedFile(uploaded api.UploadFile, destPath string) error {
	src, err := uploaded.Open()
	if err != nil {
		return err
	}
	defer src.Close()

	out, err := os.Create(destPath)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, src)
	return err
}
