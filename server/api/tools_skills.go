package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/gin-gonic/gin"
)

const (
	maxSkillWriteBody  = 2 << 20
	maxSkillUploadBody = 20 << 20
)

type ToolService interface {
	CheckReady() error
	CheckToolExists(key string) error
	CheckCustomToolEditable(key string) error
	ListTools() (any, error)
	UpdateTool(key string, request ToolUpdateRequest) error
	ResetTool(key string) error
	CreateCustomTool(request CustomToolRequest) (string, error)
	UpdateCustomTool(key string, request CustomToolRequest) error
	DeleteCustomTool(key string) error
	TestCustomTool(ctx context.Context, request CustomToolTestRequest) (CustomToolTestResult, error)
}

type MCPService interface {
	CheckReady() error
	ListMCP() (any, error)
	SaveMCP(ctx context.Context, request MCPConfigRequest) (int64, error)
	DeleteMCP(id int64) error
	MCPTools(id int64) ([]db.MCPTool, error)
	RefreshMCP(ctx context.Context, id int64) ([]db.MCPTool, error)
}

type SkillService interface {
	CheckSkillName(name string) error
	CheckSkillPath(name, relPath string) error
	ListSkills() (any, error)
	CreateSkill(request SkillCreateRequest) error
	UploadSkill(filename string, file io.Reader, overwrite bool) (SkillUploadResult, error)
	DeleteSkill(name string) error
	MissingSkills(limit int) (any, error)
	SkillUsage(name string, limit int) (any, error)
	UpdateSkillMeta(name string, request SkillMetaRequest) error
	CreateSkillDir(name string, request SkillDirRequest) (string, error)
	ListSkillFiles(name string) ([]string, error)
	ReadSkillFile(name, relPath string) (SkillFileResult, error)
	WriteSkillFile(name, relPath string, request SkillWriteRequest) error
	DeleteSkillPath(name, relPath string) (string, error)
}

type ToolsSkillsHandler struct {
	tools  ToolService
	mcp    MCPService
	skills SkillService
}

type ToolUpdateRequest struct {
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Enabled     bool            `json:"enabled"`
}

type CustomToolRequest struct {
	Key         string          `json:"key"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Enabled     bool            `json:"enabled"`
	Kind        string          `json:"kind"`
	Exec        json.RawMessage `json:"exec"`
	Deferred    bool            `json:"deferred"`
}

type CustomToolTestRequest struct {
	Kind   string          `json:"kind"`
	Exec   json.RawMessage `json:"exec"`
	Params map[string]any  `json:"params"`
}

type CustomToolTestResult struct {
	Output  string `json:"output"`
	IsError bool   `json:"is_error"`
}

type MCPConfigRequest struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	Transport string          `json:"transport"`
	Command   string          `json:"command,omitempty"`
	Args      json.RawMessage `json:"args"`
	Env       json.RawMessage `json:"env"`
	URL       string          `json:"url,omitempty"`
	Enabled   bool            `json:"enabled"`
	Insecure  bool            `json:"insecure"`
	Tools     []string        `json:"tools,omitempty"`
}

type SkillCreateRequest struct {
	Name          string   `json:"name"`
	Description   string   `json:"description"`
	License       string   `json:"license"`
	Compatibility string   `json:"compatibility"`
	MCPs          []string `json:"mcps"`
	Instructions  string   `json:"instructions"`
}

type SkillMetaRequest struct {
	MCPs          *[]string `json:"mcps"`
	Description   *string   `json:"description"`
	License       *string   `json:"license"`
	Compatibility *string   `json:"compatibility"`
}

type SkillDirRequest struct {
	Path string `json:"path"`
}

type SkillWriteRequest struct {
	Content string `json:"content"`
}

type SkillUploadResult struct {
	Name  string `json:"name"`
	Files int    `json:"files"`
}

type SkillFileResult struct {
	Content string `json:"content"`
	File    string `json:"file"`
}

func NewToolsSkillsHandler(tools ToolService, mcp MCPService, skills SkillService) *ToolsSkillsHandler {
	return &ToolsSkillsHandler{tools: tools, mcp: mcp, skills: skills}
}

func (handler *ToolsSkillsHandler) RegisterRoutes(engine *gin.Engine) {
	engine.GET("/api/tools", handler.listTools)
	engine.PUT("/api/tools/:key", handler.updateTool)
	engine.POST("/api/tools/custom", handler.createCustomTool)
	engine.POST("/api/tools/custom/test", handler.testCustomTool)
	engine.PUT("/api/tools/custom/:key", handler.updateCustomTool)
	engine.DELETE("/api/tools/custom/:key", handler.deleteCustomTool)
	engine.POST("/api/tools/:key/reset", handler.resetTool)

	engine.GET("/api/mcp", handler.listMCP)
	engine.POST("/api/mcp", handler.saveMCP)
	engine.DELETE("/api/mcp/:id", handler.deleteMCP)
	engine.GET("/api/mcp/:id/tools", handler.mcpTools)
	engine.POST("/api/mcp/:id/refresh", handler.refreshMCP)

	engine.GET("/api/skills", handler.listSkills)
	engine.POST("/api/skills", handler.createSkill)
	engine.POST("/api/skills/upload", handler.uploadSkill)
	engine.DELETE("/api/skills/:name", handler.deleteSkill)
	engine.GET("/api/skills/missing", handler.missingSkills)
	engine.GET("/api/skills/:name/usage", handler.skillUsage)
	engine.PUT("/api/skills/:name/meta", handler.updateSkillMeta)
	engine.POST("/api/skills/:name/dirs", handler.createSkillDir)
	engine.GET("/api/skills/:name/files", handler.listSkillFiles)
	engine.GET("/api/skills/:name/files/*file", handler.readSkillFile)
	engine.PUT("/api/skills/:name/files/*file", handler.writeSkillFile)
	engine.DELETE("/api/skills/:name/files/*file", handler.deleteSkillPath)
}

func (handler *ToolsSkillsHandler) listTools(ginCtx *gin.Context) {
	tools, err := handler.tools.ListTools()
	writeResult(ginCtx, http.StatusOK, gin.H{"tools": tools}, err)
}

func (handler *ToolsSkillsHandler) updateTool(ginCtx *gin.Context) {
	key := ginCtx.Param("key")
	if err := handler.tools.CheckToolExists(key); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request ToolUpdateRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	err := handler.tools.UpdateTool(key, request)
	writeResult(ginCtx, http.StatusOK, gin.H{"ok": true}, err)
}

func (handler *ToolsSkillsHandler) resetTool(ginCtx *gin.Context) {
	err := handler.tools.ResetTool(ginCtx.Param("key"))
	writeResult(ginCtx, http.StatusOK, gin.H{"ok": true}, err)
}

func (handler *ToolsSkillsHandler) createCustomTool(ginCtx *gin.Context) {
	if err := handler.tools.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request CustomToolRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	key, err := handler.tools.CreateCustomTool(request)
	writeResult(ginCtx, http.StatusOK, gin.H{"key": key}, err)
}

func (handler *ToolsSkillsHandler) testCustomTool(ginCtx *gin.Context) {
	if err := handler.tools.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request CustomToolTestRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), InvalidMessage("invalid request body")); err != nil {
		WriteError(ginCtx, err)
		return
	}
	result, err := handler.tools.TestCustomTool(ginCtx.Request.Context(), request)
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *ToolsSkillsHandler) updateCustomTool(ginCtx *gin.Context) {
	key := ginCtx.Param("key")
	if err := handler.tools.CheckCustomToolEditable(key); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request CustomToolRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	err := handler.tools.UpdateCustomTool(key, request)
	writeResult(ginCtx, http.StatusOK, gin.H{"ok": true}, err)
}

func (handler *ToolsSkillsHandler) deleteCustomTool(ginCtx *gin.Context) {
	key := ginCtx.Param("key")
	err := handler.tools.DeleteCustomTool(key)
	writeResult(ginCtx, http.StatusOK, gin.H{"deleted": key}, err)
}

func (handler *ToolsSkillsHandler) listMCP(ginCtx *gin.Context) {
	servers, err := handler.mcp.ListMCP()
	writeResult(ginCtx, http.StatusOK, gin.H{"servers": servers}, err)
}

func (handler *ToolsSkillsHandler) saveMCP(ginCtx *gin.Context) {
	if err := handler.mcp.CheckReady(); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request MCPConfigRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	id, err := handler.mcp.SaveMCP(ginCtx.Request.Context(), request)
	writeResult(ginCtx, http.StatusOK, gin.H{"id": id}, err)
}

func (handler *ToolsSkillsHandler) deleteMCP(ginCtx *gin.Context) {
	id, _ := strconv.ParseInt(ginCtx.Param("id"), 10, 64)
	err := handler.mcp.DeleteMCP(id)
	writeResult(ginCtx, http.StatusOK, gin.H{"deleted": id}, err)
}

func (handler *ToolsSkillsHandler) mcpTools(ginCtx *gin.Context) {
	id, _ := strconv.ParseInt(ginCtx.Param("id"), 10, 64)
	tools, err := handler.mcp.MCPTools(id)
	writeResult(ginCtx, http.StatusOK, gin.H{"tools": tools}, err)
}

func (handler *ToolsSkillsHandler) refreshMCP(ginCtx *gin.Context) {
	id, _ := strconv.ParseInt(ginCtx.Param("id"), 10, 64)
	tools, err := handler.mcp.RefreshMCP(ginCtx.Request.Context(), id)
	writeResult(ginCtx, http.StatusOK, gin.H{"tools": tools}, err)
}

func (handler *ToolsSkillsHandler) listSkills(ginCtx *gin.Context) {
	skills, err := handler.skills.ListSkills()
	writeResult(ginCtx, http.StatusOK, gin.H{"skills": skills}, err)
}

func (handler *ToolsSkillsHandler) createSkill(ginCtx *gin.Context) {
	var request SkillCreateRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	err := handler.skills.CreateSkill(request)
	writeResult(ginCtx, http.StatusCreated, gin.H{"name": request.Name}, err)
}

func (handler *ToolsSkillsHandler) uploadSkill(ginCtx *gin.Context) {
	request := ginCtx.Request
	request.Body = http.MaxBytesReader(ginCtx.Writer, request.Body, maxSkillUploadBody)
	file, header, err := request.FormFile("file")
	if request.MultipartForm != nil {
		defer request.MultipartForm.RemoveAll()
	}
	if err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "the uploaded file is missing (form field file) or exceeds the size limit", Cause: err})
		return
	}
	defer file.Close()
	result, err := handler.skills.UploadSkill(header.Filename, file, ginCtx.Query("overwrite") == "true")
	writeResult(ginCtx, http.StatusCreated, result, err)
}

func (handler *ToolsSkillsHandler) deleteSkill(ginCtx *gin.Context) {
	name := ginCtx.Param("name")
	err := handler.skills.DeleteSkill(name)
	writeResult(ginCtx, http.StatusOK, gin.H{"deleted": name}, err)
}

func (handler *ToolsSkillsHandler) missingSkills(ginCtx *gin.Context) {
	limit, _ := strconv.Atoi(ginCtx.Query("limit"))
	missing, err := handler.skills.MissingSkills(limit)
	writeResult(ginCtx, http.StatusOK, gin.H{"missing": missing}, err)
}

func (handler *ToolsSkillsHandler) skillUsage(ginCtx *gin.Context) {
	limit, _ := strconv.Atoi(ginCtx.Query("limit"))
	calls, err := handler.skills.SkillUsage(ginCtx.Param("name"), limit)
	writeResult(ginCtx, http.StatusOK, gin.H{"calls": calls}, err)
}

func (handler *ToolsSkillsHandler) updateSkillMeta(ginCtx *gin.Context) {
	name := ginCtx.Param("name")
	if err := handler.skills.CheckSkillName(name); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request SkillMetaRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	err := handler.skills.UpdateSkillMeta(name, request)
	writeResult(ginCtx, http.StatusOK, gin.H{"ok": true}, err)
}

func (handler *ToolsSkillsHandler) createSkillDir(ginCtx *gin.Context) {
	name := ginCtx.Param("name")
	if err := handler.skills.CheckSkillName(name); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request SkillDirRequest
	if err := BindJSON(ginCtx, 0, &request, AllowTrailing(), RawDecodeError()); err != nil {
		WriteError(ginCtx, err)
		return
	}
	dir, err := handler.skills.CreateSkillDir(name, request)
	writeResult(ginCtx, http.StatusCreated, gin.H{"dir": dir}, err)
}

func (handler *ToolsSkillsHandler) listSkillFiles(ginCtx *gin.Context) {
	files, err := handler.skills.ListSkillFiles(ginCtx.Param("name"))
	writeResult(ginCtx, http.StatusOK, gin.H{"files": files}, err)
}

func (handler *ToolsSkillsHandler) readSkillFile(ginCtx *gin.Context) {
	result, err := handler.skills.ReadSkillFile(ginCtx.Param("name"), skillFileParam(ginCtx))
	writeResult(ginCtx, http.StatusOK, result, err)
}

func (handler *ToolsSkillsHandler) writeSkillFile(ginCtx *gin.Context) {
	name := ginCtx.Param("name")
	relPath := skillFileParam(ginCtx)
	if err := handler.skills.CheckSkillPath(name, relPath); err != nil {
		WriteError(ginCtx, err)
		return
	}
	var request SkillWriteRequest
	if err := BindJSON(ginCtx, maxSkillWriteBody, &request, AllowTrailing(), InvalidMessage("invalid request body")); err != nil {
		WriteError(ginCtx, &ServiceError{Kind: ErrValidation, Message: "invalid request body", Cause: err})
		return
	}
	err := handler.skills.WriteSkillFile(name, relPath, request)
	writeResult(ginCtx, http.StatusOK, gin.H{"ok": true}, err)
}

func (handler *ToolsSkillsHandler) deleteSkillPath(ginCtx *gin.Context) {
	file, err := handler.skills.DeleteSkillPath(ginCtx.Param("name"), skillFileParam(ginCtx))
	writeResult(ginCtx, http.StatusOK, gin.H{"deleted": file}, err)
}

func skillFileParam(ginCtx *gin.Context) string {
	// Remove only Gin's separator; a second slash is part of the input to validate.
	return strings.TrimPrefix(ginCtx.Param("file"), "/")
}
