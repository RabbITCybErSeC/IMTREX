package api

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	MaxWorkspaceReadBytes   int64 = 2 << 20
	MaxWorkspaceWriteBytes  int64 = 4 << 20
	MaxWorkspaceUploadBytes int64 = 512 << 20
	MaxChatUploadBytes      int64 = 128 << 20
	maxMultipartMemoryBytes int64 = 32 << 20
)

// WorkspaceEntry describes one file or directory returned by workspace listing.
type WorkspaceEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"`
}

// WorkspaceListResult is the response payload for GET /api/workspace/list.
type WorkspaceListResult struct {
	Path    string           `json:"path"`
	Entries []WorkspaceEntry `json:"entries"`
}

// WorkspaceReadResult is the response payload for GET /api/workspace/read.
type WorkspaceReadResult struct {
	Path     string  `json:"path"`
	Size     int64   `json:"size"`
	TooLarge bool    `json:"too_large,omitempty"`
	Binary   bool    `json:"binary"`
	Content  *string `json:"content,omitempty"`
}

// WorkspaceDownload identifies a verified workspace file for streaming download.
type WorkspaceDownload struct {
	AbsPath  string
	Filename string
}

// UploadFile represents a single multipart file descriptor passed to a service.
type UploadFile struct {
	Filename string
	Size     int64
	Open     func() (io.ReadCloser, error)
}

// UploadReader parses multipart upload parts after pre-upload domain validation.
type UploadReader func() ([]UploadFile, error)

// ChatAttachment describes a saved chat upload returned to the frontend.
type ChatAttachment struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	Abs  string `json:"abs,omitempty"`
}

type workspaceWriteRequest struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

type workspaceMkdirRequest struct {
	Path string `json:"path"`
}

// WorkspaceService defines domain operations for workspace files and chat uploads.
type WorkspaceService interface {
	List(ctx context.Context, relPath string) (WorkspaceListResult, error)
	Read(ctx context.Context, relPath string) (WorkspaceReadResult, error)
	Write(ctx context.Context, relPath, content string) (string, error)
	Mkdir(ctx context.Context, relPath string) (string, error)
	Delete(ctx context.Context, relPath string) error
	ResolveDownload(ctx context.Context, relPath string) (WorkspaceDownload, error)
	Upload(ctx context.Context, relDir string, readFiles UploadReader) (int, error)
	UploadChat(ctx context.Context, scope, id string, readFiles UploadReader) ([]ChatAttachment, error)
}

// WorkspaceHandler serves workspace file-manager and chat upload HTTP routes.
type WorkspaceHandler struct {
	service            WorkspaceService
	maxWriteBytes      int64
	maxUploadBytes     int64
	maxChatUploadBytes int64
}

// NewWorkspaceHandler constructs a WorkspaceHandler backed by service.
func NewWorkspaceHandler(service WorkspaceService) *WorkspaceHandler {
	return &WorkspaceHandler{
		service:            service,
		maxWriteBytes:      MaxWorkspaceWriteBytes,
		maxUploadBytes:     MaxWorkspaceUploadBytes,
		maxChatUploadBytes: MaxChatUploadBytes,
	}
}

// RegisterRoutes mounts workspace and chat upload routes on engine.
func (handler *WorkspaceHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/workspace/list", handler.list)
	engine.GET("/api/workspace/read", handler.read)
	engine.POST("/api/workspace/write", handler.write)
	engine.POST("/api/workspace/mkdir", handler.mkdir)
	engine.DELETE("/api/workspace/delete", handler.delete)
	engine.GET("/api/workspace/download", handler.download)
	engine.POST("/api/workspace/upload", handler.upload)
	engine.POST("/api/chat/upload", handler.chatUpload)
}

func (handler *WorkspaceHandler) list(ginCtx *gin.Context) {
	result, err := handler.service.List(ginCtx.Request.Context(), ginCtx.Query("path"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *WorkspaceHandler) read(ginCtx *gin.Context) {
	result, err := handler.service.Read(ginCtx.Request.Context(), ginCtx.Query("path"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, result)
}

func (handler *WorkspaceHandler) write(ginCtx *gin.Context) {
	var request workspaceWriteRequest
	if err := BindJSON(ginCtx, handler.maxWriteBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	savedPath, err := handler.service.Write(ginCtx.Request.Context(), request.Path, request.Content)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true, "path": savedPath})
}

func (handler *WorkspaceHandler) mkdir(ginCtx *gin.Context) {
	var request workspaceMkdirRequest
	if err := BindJSON(ginCtx, handler.maxWriteBytes, &request); err != nil {
		WriteError(ginCtx, err)
		return
	}
	createdPath, err := handler.service.Mkdir(ginCtx.Request.Context(), request.Path)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true, "path": createdPath})
}

func (handler *WorkspaceHandler) delete(ginCtx *gin.Context) {
	if err := handler.service.Delete(ginCtx.Request.Context(), ginCtx.Query("path")); err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"ok": true})
}

func (handler *WorkspaceHandler) download(ginCtx *gin.Context) {
	download, err := handler.service.ResolveDownload(ginCtx.Request.Context(), ginCtx.Query("path"))
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	file, err := os.Open(download.AbsPath)
	if err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrNotFound, Message: "the file does not exist"})
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.IsDir() {
		WriteError(ginCtx, &ServiceError{Kind: ErrNotFound, Message: "the file does not exist"})
		return
	}
	// RFC 5987 filename* keeps non-ASCII names intact while filename serves as fallback.
	ginCtx.Header(
		"Content-Disposition",
		"attachment; filename=\""+sanitizeContentDispositionFilename(download.Filename)+"\"; filename*=UTF-8''"+url.PathEscape(download.Filename),
	)
	ginCtx.Header("Accept-Ranges", "bytes")
	http.ServeContent(ginCtx.Writer, ginCtx.Request, download.Filename, info.ModTime(), file)
}

func (handler *WorkspaceHandler) upload(ginCtx *gin.Context) {
	readFiles, cleanup := multipartUploadReader(ginCtx, handler.maxUploadBytes, true)
	defer cleanup()

	saved, err := handler.service.Upload(ginCtx.Request.Context(), ginCtx.Query("path"), readFiles)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"uploaded": saved})
}

func (handler *WorkspaceHandler) chatUpload(ginCtx *gin.Context) {
	readFiles, cleanup := multipartUploadReader(ginCtx, handler.maxChatUploadBytes, false)
	defer cleanup()

	attachments, err := handler.service.UploadChat(ginCtx.Request.Context(), ginCtx.Query("scope"), ginCtx.Query("id"), readFiles)
	if err != nil {
		WriteError(ginCtx, err)
		return
	}
	WriteJSON(ginCtx, http.StatusOK, map[string]any{"attachments": attachments})
}

// multipartUploadReader defers body parsing until the service verifies directory
// confinement and task delete barriers so rejected requests never buffer or spill uploads.
func multipartUploadReader(ginCtx *gin.Context, maxBytes int64, includeCause bool) (UploadReader, func()) {
	cleanup := func() {
		if ginCtx.Request != nil && ginCtx.Request.MultipartForm != nil {
			_ = ginCtx.Request.MultipartForm.RemoveAll()
		}
	}
	reader := func() ([]UploadFile, error) {
		if ginCtx.Request == nil || ginCtx.Request.Body == nil {
			return nil, &ServiceError{
				Kind:    ErrValidation,
				Message: "failed to parse the upload, or it exceeds the size limit",
			}
		}
		ginCtx.Request.Body = http.MaxBytesReader(ginCtx.Writer, ginCtx.Request.Body, maxBytes)
		if err := ginCtx.Request.ParseMultipartForm(maxMultipartMemoryBytes); err != nil {
			message := "failed to parse the upload, or it exceeds the size limit"
			if includeCause {
				message += ": " + err.Error()
			}
			return nil, &ServiceError{Kind: ErrValidation, Message: message, Cause: err}
		}
		headers := ginCtx.Request.MultipartForm.File["file"]
		if len(headers) == 0 {
			return nil, &ServiceError{
				Kind:    ErrValidation,
				Message: "the uploaded file is missing (form field file)",
			}
		}
		files := make([]UploadFile, 0, len(headers))
		for _, header := range headers {
			part := header
			files = append(files, UploadFile{
				Filename: part.Filename,
				Size:     part.Size,
				Open: func() (io.ReadCloser, error) {
					return part.Open()
				},
			})
		}
		return files, nil
	}
	return reader, cleanup
}

func sanitizeContentDispositionFilename(name string) string {
	name = strings.ReplaceAll(name, "\"", "")
	name = strings.ReplaceAll(name, "\\", "")
	name = strings.ReplaceAll(name, "\n", "")
	name = strings.ReplaceAll(name, "\r", "")
	return name
}
