package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/RabbITCybErSeC/IMTREX/agent"
	"github.com/RabbITCybErSeC/IMTREX/db"
	"github.com/RabbITCybErSeC/IMTREX/internal/agentkit/skill"
	actool "github.com/RabbITCybErSeC/IMTREX/internal/agentkit/tool"
	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

type toolService struct{ server *Server }
type mcpService struct{ server *Server }
type skillService struct{ server *Server }

func newToolService(server *Server) toolService   { return toolService{server: server} }
func newMCPService(server *Server) mcpService     { return mcpService{server: server} }
func newSkillService(server *Server) skillService { return skillService{server: server} }

func (service toolService) CheckReady() error {
	_, err := service.server.requirePG()
	return err
}

func (service toolService) CheckToolExists(key string) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	current, err := pg.GetTool(key)
	if err != nil {
		return toolsSkillsInternalError(err)
	}
	if current == nil {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "tool not found: " + key}
	}
	return nil
}

func (service toolService) CheckCustomToolEditable(key string) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	existing, err := pg.GetTool(key)
	if err != nil {
		return toolsSkillsInternalError(err)
	}
	if existing == nil || existing.System {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "only a custom tool can be edited"}
	}
	return nil
}

func (service mcpService) CheckReady() error {
	_, err := service.server.requirePG()
	return err
}

func (service skillService) CheckSkillName(name string) error {
	if !validSkillName(name) {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "invalid skill name"}
	}
	return nil
}

func (service skillService) CheckSkillPath(name, relPath string) error {
	if _, message := service.server.resolveSkillPath(name, relPath); message != "" {
		return &api.ServiceError{Kind: api.ErrValidation, Message: message}
	}
	return nil
}

func toolsSkillsInternalError(err error) error {
	return &api.ServiceError{Message: err.Error(), Cause: err}
}

func (service toolService) ListTools() (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	tools, err := pg.ListTools()
	if err != nil {
		return nil, toolsSkillsInternalError(err)
	}
	if tools == nil {
		tools = []*db.Tool{}
	}
	counts, err := pg.ToolUsageCounts()
	if err != nil {
		log.Printf("[tools] failed to read the call statistics: %v", err)
	} else {
		for _, tool := range tools {
			tool.Calls = counts[tool.Key]
		}
	}
	return tools, nil
}

func (service toolService) UpdateTool(key string, request api.ToolUpdateRequest) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	current, err := pg.GetTool(key)
	if err != nil {
		return toolsSkillsInternalError(err)
	}
	if current == nil {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "tool not found: " + key}
	}
	agents, _ := json.Marshal(request.Agents)
	if err := pg.UpdateTool(key, request.Description, request.Schema, agents, request.Enabled); err != nil {
		return toolsSkillsInternalError(err)
	}
	return nil
}

func (service toolService) ResetTool(key string) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != key {
			continue
		}
		schema, _ := json.Marshal(seed.Schema)
		agents, _ := json.Marshal(seed.Agents)
		if err := pg.UpsertToolForce(seed.Key, seed.Desc, schema, agents); err != nil {
			return toolsSkillsInternalError(err)
		}
		return nil
	}
	autoAgents, _ := json.Marshal([]string{"auto"})
	for _, tool := range append(service.server.orchestrationTools(), service.server.platformTools()...) {
		if tool.Name() != key {
			continue
		}
		schema, _ := json.Marshal(tool.InputSchema())
		if err := pg.UpsertToolForce(tool.Name(), tool.Description(), schema, autoAgents); err != nil {
			return toolsSkillsInternalError(err)
		}
		return nil
	}
	return &api.ServiceError{Kind: api.ErrNotFound, Message: "not a builtin tool, or it does not exist: " + key}
}

func (service toolService) CreateCustomTool(request api.CustomToolRequest) (string, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(request.Key)
	if !reToolKey.MatchString(key) {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: "key must start with a lowercase letter and contain only lowercase letters/digits/underscores"}
	}
	tool, err := customToolFromRequest(key, request)
	if err != nil {
		return "", err
	}
	if existing, _ := pg.GetTool(key); existing != nil {
		return "", &api.ServiceError{Kind: api.ErrConflict, Message: "that key already exists (as a builtin or custom tool)"}
	}
	if err := pg.CreateCustomTool(tool); err != nil {
		return "", toolsSkillsInternalError(err)
	}
	return key, nil
}

func (service toolService) UpdateCustomTool(key string, request api.CustomToolRequest) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	existing, err := pg.GetTool(key)
	if err != nil {
		return toolsSkillsInternalError(err)
	}
	if existing == nil || existing.System {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "only a custom tool can be edited"}
	}
	tool, err := customToolFromRequest(key, request)
	if err != nil {
		return err
	}
	if err := pg.UpdateCustomTool(tool); err != nil {
		return toolsSkillsInternalError(err)
	}
	return nil
}

func customToolFromRequest(key string, request api.CustomToolRequest) (*db.Tool, error) {
	switch request.Kind {
	case "command", "script", "http", "shell":
	default:
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "kind must be command / script / http / shell"}
	}
	if request.Kind == "http" && !hasSchemaProps(request.Schema) {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "an http tool must provide a parameter JSON Schema (it cannot be empty)"}
	}
	return &db.Tool{
		Key: key, Description: request.Description, Schema: request.Schema, Agents: request.Agents,
		Enabled: request.Enabled, Kind: request.Kind, Exec: request.Exec, Deferred: request.Deferred,
	}, nil
}

func (service toolService) DeleteCustomTool(key string) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if err := pg.DeleteCustomTool(key); err != nil {
		return toolsSkillsInternalError(err)
	}
	return nil
}

func (service toolService) TestCustomTool(ctx context.Context, request api.CustomToolTestRequest) (api.CustomToolTestResult, error) {
	if _, err := service.server.requirePG(); err != nil {
		return api.CustomToolTestResult{}, err
	}
	params := request.Params
	if params == nil {
		params = map[string]any{}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	toolContext := &actool.ToolContext{WorkingDir: service.server.m.dir}
	var result actool.Result
	switch request.Kind {
	case "command":
		result, _ = service.server.runCommandTool(ctx, request.Exec, params, toolContext)
	case "script":
		result, _ = service.server.runScriptTool(ctx, "test", request.Exec, params, toolContext)
	case "http":
		result, _ = service.server.runHTTPTool(ctx, request.Exec, params, toolContext)
	case "shell":
		return api.CustomToolTestResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "a shell-type tool is a bash environment declaration and has nothing to execute"}
	default:
		return api.CustomToolTestResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: "unknown tool type: " + request.Kind}
	}
	return api.CustomToolTestResult{Output: result.Flatten(), IsError: result.IsError}, nil
}

func (service mcpService) ListMCP() (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	servers, err := pg.ListMCP()
	if err != nil {
		return nil, toolsSkillsInternalError(err)
	}
	masked := make([]db.MCPServer, 0, len(servers))
	for _, serverConfig := range servers {
		copyConfig := *serverConfig
		copyConfig.Env = maskMCPEnv(serverConfig.Env)
		masked = append(masked, copyConfig)
	}
	return masked, nil
}

func (service mcpService) SaveMCP(ctx context.Context, request api.MCPConfigRequest) (int64, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return 0, err
	}
	config := db.MCPServer(request)
	isNew := config.ID == 0
	if !isNew {
		existingList, err := pg.ListMCP()
		if err != nil {
			return 0, toolsSkillsInternalError(err)
		}
		for _, existing := range existingList {
			if existing.ID == config.ID {
				config.Env = mergeMCPEnv(existing.Env, config.Env)
				break
			}
		}
	}
	id, err := pg.SaveMCP(&config)
	if err != nil {
		return 0, toolsSkillsInternalError(err)
	}
	// Only discover on initial add; plain updates must not re-spawn the server.
	if isNew && config.Enabled {
		config.ID = id
		ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		if err := service.server.discoverAndCacheMCP(ctx, &config); err != nil {
			log.Printf("[mcp] tool discovery failed after adding %s: %v", config.Name, err)
		}
	}
	return id, nil
}

func (service mcpService) DeleteMCP(id int64) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if err := pg.DeleteMCP(id); err != nil {
		return toolsSkillsInternalError(err)
	}
	return nil
}

func (service mcpService) MCPTools(id int64) ([]db.MCPTool, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	tools, err := pg.MCPToolsDetailed(id)
	if err != nil {
		return nil, toolsSkillsInternalError(err)
	}
	if tools == nil {
		tools = []db.MCPTool{}
	}
	return tools, nil
}

func (service mcpService) RefreshMCP(ctx context.Context, id int64) ([]db.MCPTool, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	servers, err := pg.ListMCP()
	if err != nil {
		return nil, toolsSkillsInternalError(err)
	}
	var target *db.MCPServer
	for _, serverConfig := range servers {
		if serverConfig.ID == id {
			target = serverConfig
			break
		}
	}
	if target == nil {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "MCP not found"}
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if err := service.server.discoverAndCacheMCP(ctx, target); err != nil {
		return nil, &api.ServiceError{Kind: api.ErrUpstream, Message: "tool discovery failed: " + err.Error(), Cause: err}
	}
	tools, _ := pg.MCPToolsDetailed(id)
	return tools, nil
}

func (service skillService) ListSkills() (any, error) {
	skillDir := service.server.skillDir
	_ = os.MkdirAll(skillDir, 0o755)
	registry, _ := skill.LoadDir(skillDir)
	metaByDir := map[string]skill.Skill{}
	if registry != nil {
		for _, entry := range registry.List() {
			if entry.Dir != "" {
				metaByDir[filepath.Base(entry.Dir)] = entry
			}
		}
	}
	entries, err := os.ReadDir(skillDir)
	if err != nil {
		return nil, toolsSkillsInternalError(err)
	}
	// The usage ledger is best effort; list skills even if the read fails.
	statBySkill := map[string]db.SkillStat{}
	if manager := service.server.m; manager != nil && manager.pg != nil {
		stats, err := manager.pg.SkillStats()
		if err != nil {
			log.Printf("[skills] failed to read the call statistics: %v", err)
		}
		for _, stat := range stats {
			statBySkill[stat.Skill] = stat
		}
	}
	nodes := []skillFileNode{}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		node := skillFileNode{Name: name, Agents: []string{}}
		if stat, ok := statBySkill[name]; ok {
			node.Calls, node.Tasks, node.Agents, node.LastUsed = stat.Calls, stat.Tasks, stat.Agents, stat.LastUsed
		}
		if meta, ok := metaByDir[name]; ok {
			node.Description = meta.Description
			node.License = meta.License
			node.Compatibility = meta.Compatibility
			node.MCPs = meta.MCPs
		}
		node.Files, _ = walkSkillFiles(filepath.Join(skillDir, name))
		if node.Files == nil {
			node.Files = []string{}
		}
		nodes = append(nodes, node)
	}
	return nodes, nil
}

func (service skillService) SkillUsage(name string, limit int) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	if !validSkillName(name) {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: "illegal skill name"}
	}
	calls, err := pg.RecentSkillCalls(name, limit)
	if err != nil {
		return nil, toolsSkillsInternalError(err)
	}
	return calls, nil
}

func (service skillService) MissingSkills(limit int) (any, error) {
	pg, err := service.server.requirePG()
	if err != nil {
		return nil, err
	}
	missing, err := pg.MissingSkillStats(limit)
	if err != nil {
		return nil, toolsSkillsInternalError(err)
	}
	return missing, nil
}

func (service skillService) CreateSkill(request api.SkillCreateRequest) error {
	if !validSkillName(request.Name) {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "skill name must be 1-64 lowercase alphanumeric/hyphen characters, not starting/ending/doubling hyphens"}
	}
	if strings.TrimSpace(request.Description) == "" {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "description is required"}
	}
	skillPath := filepath.Join(service.server.skillDir, request.Name)
	if _, err := os.Stat(skillPath); err == nil {
		return &api.ServiceError{Kind: api.ErrConflict, Message: "skill already exists"}
	}
	if err := os.MkdirAll(skillPath, 0o755); err != nil {
		return toolsSkillsInternalError(err)
	}
	var content strings.Builder
	content.WriteString("---\n")
	fmt.Fprintf(&content, "name: %s\n", request.Name)
	fmt.Fprintf(&content, "description: %s\n", request.Description)
	if request.License != "" {
		fmt.Fprintf(&content, "license: %s\n", request.License)
	}
	if request.Compatibility != "" {
		fmt.Fprintf(&content, "compatibility: %s\n", request.Compatibility)
	}
	if mcps := cleanStrs(request.MCPs); len(mcps) > 0 {
		fmt.Fprintf(&content, "mcps: %s\n", strings.Join(mcps, ", "))
	}
	content.WriteString("---\n")
	if strings.TrimSpace(request.Instructions) != "" {
		content.WriteString(request.Instructions)
	} else {
		fmt.Fprintf(&content, "## %s\n\n", request.Name)
		content.WriteString("<!-- Describe step-by-step instructions in Markdown. -->\n\n")
		content.WriteString("1. \n2. \n3. \n")
	}
	if err := os.WriteFile(filepath.Join(skillPath, "SKILL.md"), []byte(content.String()), 0o644); err != nil {
		_ = os.RemoveAll(skillPath)
		return toolsSkillsInternalError(err)
	}
	return nil
}

func (service skillService) UpdateSkillMeta(name string, request api.SkillMetaRequest) error {
	if !validSkillName(name) {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "invalid skill name"}
	}
	filename := filepath.Join(service.server.skillDir, name, "SKILL.md")
	content, err := os.ReadFile(filename)
	if err != nil {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "skill not found", Cause: err}
	}
	updated, err := rewriteSkillFrontmatter(content, request.MCPs, request.Description, request.License, request.Compatibility)
	if err != nil {
		return &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	if err := os.WriteFile(filename, updated, 0o644); err != nil {
		return toolsSkillsInternalError(err)
	}
	return nil
}

func (service skillService) UploadSkill(filename string, file io.Reader, overwrite bool) (api.SkillUploadResult, error) {
	var result api.SkillUploadResult
	buffer, err := io.ReadAll(file)
	if err != nil {
		return result, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	archive, err := newSkillZipReader(buffer)
	if err != nil {
		return result, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}
	entries := skillZipEntries(archive)
	if err := checkSkillZipMethods(entries); err != nil {
		return result, &api.ServiceError{Kind: api.ErrValidation, Message: err.Error(), Cause: err}
	}

	// The shallowest SKILL.md determines the root; ignore files outside it.
	var skillMD *skillZipEntry
	for index := range entries {
		entry := &entries[index]
		if path.Base(entry.name) == "SKILL.md" && (skillMD == nil || strings.Count(entry.name, "/") < strings.Count(skillMD.name, "/")) {
			skillMD = entry
		}
	}
	if skillMD == nil {
		return result, &api.ServiceError{Kind: api.ErrValidation, Message: "no SKILL.md was found in the archive"}
	}
	prefix := ""
	if root := path.Dir(skillMD.name); root != "." {
		prefix = root + "/"
	}
	markdown, err := readZipEntry(skillMD.f)
	if err != nil {
		return result, &api.ServiceError{Kind: api.ErrValidation, Message: "failed to read SKILL.md: " + err.Error(), Cause: err}
	}
	name := skillNameFromFrontmatter(markdown)
	if name == "" && prefix != "" {
		name = path.Base(strings.TrimSuffix(prefix, "/"))
	}
	if name == "" {
		base := path.Base(filepath.ToSlash(filename))
		name = strings.TrimSuffix(base, path.Ext(base))
	}
	if !validSkillName(name) {
		return result, &api.ServiceError{Kind: api.ErrValidation, Message: "the skill name is invalid (taken from the name field of SKILL.md): " + name +
			" (at most 64 characters, starting with a letter, using only lowercase letters/digits/hyphens or non-ASCII letters, with no spaces, dots or path separators)"}
	}

	skillDir := service.server.skillDir
	skillPath := filepath.Join(skillDir, name)
	if _, err := os.Stat(skillPath); err == nil && !overwrite {
		return result, &api.ServiceError{Kind: api.ErrConflict, Message: "the skill already exists: " + name + " (to overwrite it, confirm and retry)"}
	}
	// A bad entry aborts the upload without leaving a partially extracted skill.
	_ = os.MkdirAll(skillDir, 0o755)
	tempDir, err := os.MkdirTemp(skillDir, ".upload-*")
	if err != nil {
		return result, toolsSkillsInternalError(err)
	}
	defer os.RemoveAll(tempDir)

	var total int64
	count := 0
	for _, entry := range entries {
		if !strings.HasPrefix(entry.name, prefix) {
			continue
		}
		rel := strings.TrimPrefix(entry.name, prefix)
		if rel == "" {
			continue
		}
		clean, message := skillRelPath(rel)
		if message != "" {
			return result, &api.ServiceError{Kind: api.ErrValidation, Message: "the archive contains the illegal path " + entry.name + ": " + message}
		}
		if count++; count > maxSkillEntries {
			return result, &api.ServiceError{Kind: api.ErrValidation, Message: "the archive has too many files"}
		}
		if entry.f.UncompressedSize64 > maxSkillFileBytes {
			return result, &api.ServiceError{Kind: api.ErrValidation, Message: "file too large: " + rel}
		}
		destination := filepath.Join(tempDir, clean)
		if err := os.MkdirAll(filepath.Dir(destination), 0o755); err != nil {
			return result, toolsSkillsInternalError(err)
		}
		reader, err := entry.f.Open()
		if err != nil {
			return result, toolsSkillsInternalError(err)
		}
		// Extract all entries as regular files; never materialize archive symlinks.
		output, err := os.Create(destination)
		if err != nil {
			reader.Close()
			return result, toolsSkillsInternalError(err)
		}
		written, err := io.Copy(output, io.LimitReader(reader, maxSkillFileBytes+1))
		output.Close()
		reader.Close()
		if err != nil {
			return result, toolsSkillsInternalError(err)
		}
		total += written
		if total > maxSkillTotalBytes {
			return result, &api.ServiceError{Kind: api.ErrValidation, Message: "the archive is too large once extracted"}
		}
	}
	if _, err := os.Stat(filepath.Join(tempDir, "SKILL.md")); err != nil {
		return result, &api.ServiceError{Kind: api.ErrValidation, Message: "SKILL.md is missing after extraction", Cause: err}
	}
	if overwrite {
		_ = os.RemoveAll(skillPath)
	}
	if err := os.Rename(tempDir, skillPath); err != nil {
		return result, &api.ServiceError{Message: "installation failed: " + err.Error(), Cause: err}
	}
	return api.SkillUploadResult{Name: name, Files: count}, nil
}

func (service skillService) DeleteSkill(name string) error {
	pg, err := service.server.requirePG()
	if err != nil {
		return err
	}
	if !validSkillName(name) {
		return &api.ServiceError{Kind: api.ErrValidation, Message: "invalid skill name"}
	}
	if err := pg.DeleteSkillVisibility(name); err != nil {
		return toolsSkillsInternalError(err)
	}
	if err := os.RemoveAll(filepath.Join(service.server.skillDir, name)); err != nil {
		log.Printf("[skills] delete skill %s: %v", name, err)
		return &api.ServiceError{Message: "failed to delete skill", Cause: err}
	}
	return nil
}

func (service skillService) ListSkillFiles(name string) ([]string, error) {
	root, _, message := service.server.resolveSkillRoot(name)
	if message != "" {
		return nil, &api.ServiceError{Kind: api.ErrValidation, Message: message}
	}
	if _, err := os.Stat(root); os.IsNotExist(err) {
		return nil, &api.ServiceError{Kind: api.ErrNotFound, Message: "skill not found", Cause: err}
	}
	files, err := walkSkillFiles(root)
	if err != nil {
		log.Printf("[skills] list files %s: %v", name, err)
		return nil, &api.ServiceError{Message: "failed to list skill files", Cause: err}
	}
	if files == nil {
		files = []string{}
	}
	return files, nil
}

func (service skillService) ReadSkillFile(name, relPath string) (api.SkillFileResult, error) {
	fullPath, message := service.server.resolveSkillPath(name, relPath)
	if message != "" {
		return api.SkillFileResult{}, &api.ServiceError{Kind: api.ErrValidation, Message: message}
	}
	file, _ := filepath.Rel(filepath.Join(service.server.skillDir, name), fullPath)
	content, err := os.ReadFile(fullPath)
	if os.IsNotExist(err) {
		return api.SkillFileResult{}, &api.ServiceError{Kind: api.ErrNotFound, Message: "file not found", Cause: err}
	}
	if err != nil {
		log.Printf("[skills] read file %s/%s: %v", name, file, err)
		return api.SkillFileResult{}, &api.ServiceError{Message: "failed to read skill file", Cause: err}
	}
	return api.SkillFileResult{Content: string(content), File: filepath.ToSlash(file)}, nil
}

func (service skillService) WriteSkillFile(name, relPath string, request api.SkillWriteRequest) error {
	fullPath, message := service.server.resolveSkillPath(name, relPath)
	if message != "" {
		return &api.ServiceError{Kind: api.ErrValidation, Message: message}
	}
	if _, err := os.Stat(filepath.Join(service.server.skillDir, name)); os.IsNotExist(err) {
		return &api.ServiceError{Kind: api.ErrNotFound, Message: "skill not found", Cause: err}
	}
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		log.Printf("[skills] mkdir %s: %v", name, err)
		return &api.ServiceError{Message: "failed to create skill directory", Cause: err}
	}
	if err := os.WriteFile(fullPath, []byte(request.Content), 0o644); err != nil {
		log.Printf("[skills] write file %s: %v", name, err)
		return &api.ServiceError{Message: "failed to write skill file", Cause: err}
	}
	return nil
}

func (service skillService) CreateSkillDir(name string, request api.SkillDirRequest) (string, error) {
	if !validSkillName(name) {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: "invalid skill name"}
	}
	fullPath, message := service.server.resolveSkillPath(name, request.Path)
	if message != "" {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: message}
	}
	skillPath := filepath.Join(service.server.skillDir, name)
	dir, _ := filepath.Rel(skillPath, fullPath)
	if _, err := os.Stat(skillPath); os.IsNotExist(err) {
		return "", &api.ServiceError{Kind: api.ErrNotFound, Message: "skill not found", Cause: err}
	}
	if err := os.MkdirAll(fullPath, 0o755); err != nil {
		log.Printf("[skills] create dir %s/%s: %v", name, dir, err)
		return "", &api.ServiceError{Message: "failed to create skill directory", Cause: err}
	}
	return filepath.ToSlash(dir), nil
}

func (service skillService) DeleteSkillPath(name, relPath string) (string, error) {
	fullPath, message := service.server.resolveSkillPath(name, relPath)
	if message != "" {
		return "", &api.ServiceError{Kind: api.ErrValidation, Message: message}
	}
	file, _ := filepath.Rel(filepath.Join(service.server.skillDir, name), fullPath)
	if _, err := os.Lstat(fullPath); os.IsNotExist(err) {
		return "", &api.ServiceError{Kind: api.ErrNotFound, Message: "not found", Cause: err}
	}
	if err := os.RemoveAll(fullPath); err != nil {
		log.Printf("[skills] delete path %s/%s: %v", name, file, err)
		return "", &api.ServiceError{Message: "failed to delete skill path", Cause: err}
	}
	return filepath.ToSlash(file), nil
}
