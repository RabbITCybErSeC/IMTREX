package hookvm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type runtimeErrorValue struct {
	message string
}

type tupleValue []any

type regexpValue struct {
	pattern  string
	compiled *regexp.Regexp
}

type encodingValue struct {
	encoding *base64.Encoding
}

type vmSignal int

const (
	signalNone vmSignal = iota
	signalBreak
	signalContinue
	signalReturn
)

type hookMachine struct {
	limits         HookLimits
	context        context.Context
	start          time.Time
	deadline       time.Time
	functions      map[string]*ast.FuncDecl
	imports        map[string]string
	scopes         []map[string]any
	steps          int
	memoryBytes    int64
	recursionDepth int
	lastReturn     any
	hasReturn      bool
	trace          ExecTrace
	sourceLines    []string
	fileSet        *token.FileSet
}

var allowedImportPaths = map[string]string{
	"strings":         "strings",
	"bytes":           "bytes",
	"regexp":          "regexp",
	"encoding/json":   "json",
	"encoding/base64": "base64",
	"net/url":         "url",
}

var allowedPackageFunctions = map[string]map[string]bool{
	"strings": {
		"Contains": true, "ContainsAny": true, "ContainsRune": true,
		"HasPrefix": true, "HasSuffix": true, "EqualFold": true,
		"Index": true, "LastIndex": true, "Count": true,
		"Replace": true, "ReplaceAll": true, "Repeat": true,
		"Split": true, "SplitN": true, "Join": true,
		"TrimSpace": true, "Trim": true, "TrimPrefix": true, "TrimSuffix": true,
		"TrimLeft": true, "TrimRight": true,
		"ToLower": true, "ToUpper": true, "Cut": true,
	},
	"bytes": {
		"Contains": true, "Equal": true, "HasPrefix": true, "HasSuffix": true,
		"Index": true, "Count": true,
		"Replace": true, "ReplaceAll": true,
		"Split": true, "Join": true,
		"ToLower": true, "ToUpper": true,
		"TrimSpace": true, "TrimPrefix": true, "TrimSuffix": true,
	},
	"regexp": {
		"Compile": true, "MustCompile": true, "MatchString": true, "QuoteMeta": true,
	},
	"encoding/json": {
		"Marshal": true, "Unmarshal": true, "Valid": true, "Indent": true,
	},
	"encoding/base64": {},
	"net/url": {
		"QueryEscape": true, "QueryUnescape": true,
		"PathEscape": true, "PathUnescape": true,
		"ParseQuery": true, "Parse": true,
	},
}

var allowedMethods = map[string]bool{
	"MatchString": true, "ReplaceAllString": true, "ReplaceAllLiteralString": true,
	"FindString": true, "FindStringSubmatch": true, "FindAllString": true, "Split": true,
	"EncodeToString": true, "DecodeString": true,
	"Get": true, "Set": true, "Add": true, "Del": true, "Values": true,
	"Query": true, "String": true,
}

var allowedBase64Encodings = map[string]*base64.Encoding{
	"StdEncoding":    base64.StdEncoding,
	"RawStdEncoding": base64.RawStdEncoding,
	"URLEncoding":    base64.URLEncoding,
	"RawURLEncoding": base64.RawURLEncoding,
}

var forbiddenIdentifiers = map[string]bool{
	"unsafe": true, "os": true, "exec": true, "syscall": true,
	"reflect": true, "plugin": true, "runtime": true, "cgo": true,
	"C": true, "net": true, "time": true, "rand": true, "http": true,
}

var forbiddenCallNames = map[string]bool{
	"Open": true, "OpenFile": true, "OpenRoot": true, "Create": true,
	"ReadFile": true, "WriteFile": true, "Remove": true, "RemoveAll": true,
	"Rename": true, "Mkdir": true, "MkdirAll": true, "Chdir": true,
	"Getenv": true, "LookupEnv": true, "Setenv": true, "Environ": true,
	"Exec": true, "Command": true, "Start": true, "Dial": true,
	"DialContext": true, "DialTimeout": true, "Listen": true, "ListenPacket": true,
	"Accept": true, "Syscall": true, "Call": true, "FuncOf": true,
	"ValueOf": true, "TypeOf": true, "New": true, "NewAt": true,
	"Eval": true, "Load": true, "Plugin": true, "Exit": true,
	"Spawn": true, "Popen": true, "System": true, "Shell": true,
	"Getpid": true, "ForkExec": true, "Execve": true, "Kill": true,
}

var allowedBuiltins = map[string]bool{
	"len": true, "append": true, "make": true, "delete": true,
	"string": true, "int": true, "int64": true, "float64": true,
	"bool": true, "byte": true, "rune": true,
}

// Compile parses a Go source file, enforces the AST allowlist and build-time
// limits, and returns an immutable compiled hook.
func Compile(spec HookSpec, providedLimits ...HookLimits) (*CompiledHook, error) {
	if strings.TrimSpace(spec.Source) == "" {
		return nil, &CompileError{Message: "hook source is required"}
	}
	if len(spec.Source) > MaxSourceBytes {
		return nil, &CompileError{Message: fmt.Sprintf("hook source exceeds %d bytes", MaxSourceBytes)}
	}
	phase, phaseErr := NormalizeHookPhase(spec.Phase)
	if spec.Phase == "" {
		phase, phaseErr = PhaseResponse, nil
	}
	if phaseErr != nil {
		return nil, &CompileError{Message: phaseErr.Error()}
	}
	limits := DefaultLimits()
	if len(providedLimits) > 0 {
		limits = normalizeLimits(providedLimits[0])
	}
	fileSet := token.NewFileSet()
	file, parseErr := parser.ParseFile(fileSet, "hook.go", spec.Source, parser.AllErrors)
	if parseErr != nil {
		return nil, parserCompileError(parseErr)
	}
	if validateErr := validateHookFile(fileSet, file); validateErr != nil {
		return nil, validateErr
	}
	functions := map[string]*ast.FuncDecl{}
	for _, declaration := range file.Decls {
		function, isFunction := declaration.(*ast.FuncDecl)
		if !isFunction {
			continue
		}
		if _, exists := functions[function.Name.Name]; exists {
			return nil, compileErrorAt(fileSet, function.Pos(), "duplicate function %q", function.Name.Name)
		}
		functions[function.Name.Name] = function
	}
	entryNames := []string{
		"run", "Run", "apply", "Apply", "transform", "Transform",
		"hook", "Hook", "main", "Main", "evaluate", "Evaluate",
		"execute", "Execute", "process", "Process", "tamper", "Tamper",
	}
	var entry *ast.FuncDecl
	for _, name := range entryNames {
		if candidate := functions[name]; candidate != nil {
			entry = candidate
			break
		}
	}
	if entry == nil && len(functions) == 1 {
		for _, candidate := range functions {
			entry = candidate
		}
	}
	if entry == nil {
		return nil, &CompileError{Message: "hook needs an entry function named apply, run, transform, or hook"}
	}
	if entry.Recv != nil {
		return nil, compileErrorAt(fileSet, entry.Pos(), "methods are not allowed")
	}
	parameterCount := 0
	if entry.Type.Params != nil {
		for _, field := range entry.Type.Params.List {
			count := len(field.Names)
			if count == 0 {
				count = 1
			}
			parameterCount += count
		}
	}
	if parameterCount != 1 {
		return nil, compileErrorAt(fileSet, entry.Pos(), "entry function needs exactly one HookContext parameter")
	}
	resultCount := 0
	if entry.Type.Results != nil {
		for _, field := range entry.Type.Results.List {
			count := len(field.Names)
			if count == 0 {
				count = 1
			}
			resultCount += count
		}
	}
	if resultCount > 1 {
		return nil, compileErrorAt(fileSet, entry.Pos(), "entry function may return at most one value")
	}
	spec.Phase = phase
	return &CompiledHook{
		Spec:        spec,
		limits:      limits,
		file:        file,
		fileSet:     fileSet,
		functions:   functions,
		entry:       entry,
		sourceLines: strings.Split(spec.Source, "\n"),
	}, nil
}

func parserCompileError(parseErr error) *CompileError {
	message := parseErr.Error()
	compileErr := &CompileError{Message: message}
	parts := strings.SplitN(message, ":", 4)
	if len(parts) >= 3 {
		if line, err := strconv.Atoi(parts[1]); err == nil {
			compileErr.Line = line
		}
		if column, err := strconv.Atoi(parts[2]); err == nil {
			compileErr.Column = column
		}
		if len(parts) == 4 {
			compileErr.Message = strings.TrimSpace(parts[3])
		}
	}
	return compileErr
}

func compileErrorAt(fileSet *token.FileSet, position token.Pos, format string, args ...any) *CompileError {
	positionInfo := fileSet.Position(position)
	return &CompileError{
		Message: fmt.Sprintf(format, args...),
		Line:    positionInfo.Line,
		Column:  positionInfo.Column,
	}
}

func validateHookFile(fileSet *token.FileSet, file *ast.File) error {
	imports := map[string]string{}
	for _, declaration := range file.Decls {
		switch typed := declaration.(type) {
		case *ast.FuncDecl:
			if typed.Recv != nil {
				return compileErrorAt(fileSet, typed.Pos(), "methods and receivers are not allowed")
			}
			if typed.Type.TypeParams != nil && len(typed.Type.Params.List) > 0 {
				return compileErrorAt(fileSet, typed.Pos(), "generic functions are not allowed")
			}
			if typed.Name.Name == "init" {
				return compileErrorAt(fileSet, typed.Pos(), "init functions are not allowed")
			}
			if err := validateFunctionSignature(fileSet, typed.Type); err != nil {
				return err
			}
			if typed.Body == nil {
				return compileErrorAt(fileSet, typed.Pos(), "function body is required")
			}
			if err := validateStatementBlock(fileSet, typed.Body, imports); err != nil {
				return err
			}
		case *ast.GenDecl:
			if typed.Tok != token.IMPORT {
				return compileErrorAt(fileSet, typed.Pos(), "global declarations other than imports and functions are not allowed")
			}
			for _, specification := range typed.Specs {
				importSpec, isImport := specification.(*ast.ImportSpec)
				if !isImport {
					return compileErrorAt(fileSet, specification.Pos(), "invalid import declaration")
				}
				path, unquoteErr := strconv.Unquote(importSpec.Path.Value)
				if unquoteErr != nil {
					return compileErrorAt(fileSet, importSpec.Pos(), "invalid import path")
				}
				defaultName, allowed := allowedImportPaths[path]
				if !allowed {
					return compileErrorAt(fileSet, importSpec.Pos(), "import %q is not allowed", path)
				}
				name := defaultName
				if importSpec.Name != nil {
					name = importSpec.Name.Name
					if name == "_" || name == "." || forbiddenIdentifiers[name] {
						return compileErrorAt(fileSet, importSpec.Pos(), "import alias %q is not allowed", name)
					}
				}
				if _, exists := imports[name]; exists {
					return compileErrorAt(fileSet, importSpec.Pos(), "duplicate import alias %q", name)
				}
				imports[name] = path
			}
		default:
			return compileErrorAt(fileSet, declaration.Pos(), "unsupported top-level declaration")
		}
	}
	return nil
}

func validateFunctionSignature(fileSet *token.FileSet, functionType *ast.FuncType) error {
	resultCount := 0
	if functionType.Params != nil {
		for _, field := range functionType.Params.List {
			if err := validateTypeNode(fileSet, field.Type); err != nil {
				return err
			}
		}
	}
	if functionType.Results != nil {
		for _, field := range functionType.Results.List {
			count := len(field.Names)
			if count == 0 {
				count = 1
			}
			resultCount += count
			if err := validateTypeNode(fileSet, field.Type); err != nil {
				return err
			}
		}
	}
	if resultCount > 1 {
		return compileErrorAt(fileSet, functionType.Pos(), "multiple return values are not allowed")
	}
	return nil
}

func validateTypeNode(fileSet *token.FileSet, expression ast.Expr) error {
	if expression == nil {
		return nil
	}
	switch typed := expression.(type) {
	case *ast.Ident:
		if typed.Name == "unsafe" {
			return compileErrorAt(fileSet, typed.Pos(), "type %q is not allowed", typed.Name)
		}
		return nil
	case *ast.StarExpr:
		return compileErrorAt(fileSet, typed.Pos(), "pointers are not allowed")
	case *ast.ChanType:
		return compileErrorAt(fileSet, typed.Pos(), "channels are not allowed")
	case *ast.FuncType:
		return compileErrorAt(fileSet, typed.Pos(), "function types are not allowed")
	case *ast.ArrayType:
		return validateTypeNode(fileSet, typed.Elt)
	case *ast.MapType:
		if err := validateTypeNode(fileSet, typed.Key); err != nil {
			return err
		}
		return validateTypeNode(fileSet, typed.Value)
	case *ast.InterfaceType:
		if typed.Methods != nil && len(typed.Methods.List) > 0 {
			return compileErrorAt(fileSet, typed.Pos(), "non-empty interfaces are not allowed")
		}
		return nil
	case *ast.StructType:
		if typed.Fields != nil {
			for _, field := range typed.Fields.List {
				if err := validateTypeNode(fileSet, field.Type); err != nil {
					return err
				}
			}
		}
		return nil
	case *ast.SelectorExpr:
		root := selectorRootName(typed)
		if forbiddenIdentifiers[root] {
			return compileErrorAt(fileSet, typed.Pos(), "type reference %q is not allowed", root)
		}
		return nil
	case *ast.Ellipsis:
		return compileErrorAt(fileSet, typed.Pos(), "variadic types are not allowed")
	default:
		return compileErrorAt(fileSet, expression.Pos(), "unsupported type expression")
	}
}

func validateStatementBlock(fileSet *token.FileSet, block *ast.BlockStmt, imports map[string]string) error {
	var validationErr error
	ast.Inspect(block, func(node ast.Node) bool {
		if validationErr != nil || node == nil {
			return false
		}
		switch typed := node.(type) {
		case *ast.GoStmt:
			validationErr = compileErrorAt(fileSet, typed.Pos(), "goroutines are not allowed")
		case *ast.SendStmt:
			validationErr = compileErrorAt(fileSet, typed.Pos(), "channel sends are not allowed")
		case *ast.DeferStmt:
			validationErr = compileErrorAt(fileSet, typed.Pos(), "defer is not allowed")
		case *ast.SelectStmt:
			validationErr = compileErrorAt(fileSet, typed.Pos(), "select is not allowed")
		case *ast.SwitchStmt:
			validationErr = compileErrorAt(fileSet, typed.Pos(), "switch is not allowed")
		case *ast.TypeSwitchStmt:
			validationErr = compileErrorAt(fileSet, typed.Pos(), "type switch is not allowed")
		case *ast.LabeledStmt:
			validationErr = compileErrorAt(fileSet, typed.Pos(), "labels are not allowed")
		case *ast.FuncLit:
			validationErr = compileErrorAt(fileSet, typed.Pos(), "closures are not allowed")
		case *ast.FuncType:
			validationErr = compileErrorAt(fileSet, typed.Pos(), "function types are not allowed")
		case *ast.ChanType:
			validationErr = compileErrorAt(fileSet, typed.Pos(), "channels are not allowed")
		case *ast.StarExpr:
			validationErr = compileErrorAt(fileSet, typed.Pos(), "pointers and dereferences are not allowed")
		case *ast.UnaryExpr:
			if typed.Op == token.AND || typed.Op == token.ARROW {
				validationErr = compileErrorAt(fileSet, typed.Pos(), "address-of and channel receive are not allowed")
			}
		case *ast.BranchStmt:
			if typed.Label != nil {
				validationErr = compileErrorAt(fileSet, typed.Pos(), "labeled branches are not allowed")
			}
			if typed.Tok == token.GOTO {
				validationErr = compileErrorAt(fileSet, typed.Pos(), "goto is not allowed")
			}
		case *ast.GenDecl:
			if typed.Tok != token.VAR && typed.Tok != token.CONST {
				validationErr = compileErrorAt(fileSet, typed.Pos(), "local type declarations are not allowed")
			}
		case *ast.Ellipsis:
			validationErr = compileErrorAt(fileSet, typed.Pos(), "variadic calls are not allowed")
		case *ast.TypeAssertExpr:
			if err := validateTypeNode(fileSet, typed.Type); err != nil {
				validationErr = err
			}
		case *ast.CompositeLit:
			if err := validateTypeNode(fileSet, typed.Type); err != nil {
				validationErr = err
			}
		case *ast.CallExpr:
			validationErr = validateCallExpr(fileSet, typed, imports)
		case *ast.SelectorExpr:
			root := selectorRootName(typed)
			if forbiddenIdentifiers[root] {
				validationErr = compileErrorAt(fileSet, typed.Pos(), "reference %q is not allowed", root)
			}
		case *ast.Ident:
			if typed.Name == "unsafe" {
				validationErr = compileErrorAt(fileSet, typed.Pos(), "unsafe is not allowed")
			}
		}
		return validationErr == nil
	})
	return validationErr
}

func validateCallExpr(fileSet *token.FileSet, call *ast.CallExpr, imports map[string]string) error {
	if call.Fun == nil {
		return compileErrorAt(fileSet, call.Pos(), "invalid call")
	}
	switch function := call.Fun.(type) {
	case *ast.Ident:
		name := function.Name
		if forbiddenCallNames[name] {
			return compileErrorAt(fileSet, function.Pos(), "call to %q is not allowed", name)
		}
		if allowedBuiltins[name] {
			return nil
		}
		if imports[name] != "" {
			return compileErrorAt(fileSet, function.Pos(), "package %q cannot be called directly", name)
		}
		return nil
	case *ast.ArrayType:
		return validateTypeNode(fileSet, function)
	case *ast.MapType:
		return validateTypeNode(fileSet, function)
	case *ast.SelectorExpr:
		root, parts, ok := selectorChain(function)
		if !ok {
			methodName := function.Sel.Name
			if forbiddenCallNames[methodName] {
				return compileErrorAt(fileSet, function.Pos(), "call to %q is not allowed", methodName)
			}
			if !allowedMethods[methodName] {
				return compileErrorAt(fileSet, function.Pos(), "method call %q is not allowed", methodName)
			}
			return nil
		}
		if root == "" {
			return compileErrorAt(fileSet, function.Pos(), "unsupported call expression")
		}
		if forbiddenCallNames[parts[len(parts)-1]] || forbiddenCallNames[root] {
			return compileErrorAt(fileSet, function.Pos(), "call to %q is not allowed", parts[len(parts)-1])
		}
		if path, isPackage := imports[root]; isPackage {
			if path == "encoding/base64" {
				if len(parts) != 2 || allowedBase64Encodings[parts[0]] == nil || !allowedMethods[parts[1]] {
					return compileErrorAt(fileSet, function.Pos(), "base64 call %q is not allowed", strings.Join(parts, "."))
				}
				return nil
			}
			if len(parts) != 1 || !allowedPackageFunctions[path][parts[0]] {
				return compileErrorAt(fileSet, function.Pos(), "call %s.%s is not allowed", root, strings.Join(parts, "."))
			}
			return nil
		}
		if forbiddenIdentifiers[root] {
			return compileErrorAt(fileSet, function.Pos(), "reference %q is not allowed", root)
		}
		methodName := parts[len(parts)-1]
		if !allowedMethods[methodName] {
			return compileErrorAt(fileSet, function.Pos(), "method call %q is not allowed", methodName)
		}
		return nil
	default:
		return compileErrorAt(fileSet, call.Pos(), "unsupported call expression")
	}
}

func selectorRootName(expression ast.Expr) string {
	root, _, ok := selectorChain(expression)
	if !ok {
		return ""
	}
	return root
}

func selectorChain(expression ast.Expr) (string, []string, bool) {
	switch typed := expression.(type) {
	case *ast.Ident:
		return typed.Name, nil, true
	case *ast.SelectorExpr:
		root, parts, ok := selectorChain(typed.X)
		if !ok {
			return "", nil, false
		}
		return root, append(parts, typed.Sel.Name), true
	default:
		return "", nil, false
	}
}

func normalizeLimits(limits HookLimits) HookLimits {
	defaults := DefaultLimits()
	if limits.MaxSteps <= 0 || limits.MaxSteps > defaults.MaxSteps {
		limits.MaxSteps = defaults.MaxSteps
	}
	if limits.MaxHookDuration <= 0 || limits.MaxHookDuration > defaults.MaxHookDuration {
		limits.MaxHookDuration = defaults.MaxHookDuration
	}
	if limits.MaxPhaseDuration <= 0 || limits.MaxPhaseDuration > defaults.MaxPhaseDuration {
		limits.MaxPhaseDuration = defaults.MaxPhaseDuration
	}
	if limits.MaxMemoryBytes <= 0 || limits.MaxMemoryBytes > defaults.MaxMemoryBytes {
		limits.MaxMemoryBytes = defaults.MaxMemoryBytes
	}
	if limits.MaxStringBytes <= 0 || limits.MaxStringBytes > defaults.MaxStringBytes {
		limits.MaxStringBytes = defaults.MaxStringBytes
	}
	if limits.MaxRecursionDepth <= 0 || limits.MaxRecursionDepth > defaults.MaxRecursionDepth {
		limits.MaxRecursionDepth = defaults.MaxRecursionDepth
	}
	return limits
}

// Evaluate runs the compiled hook against one exchange and returns the mutated
// context plus the bounded execution trace. Runtime failures fail open: the
// original input is returned together with the error and partial trace.
func (hook *CompiledHook) Evaluate(ctx context.Context, input HookContext) (HookContext, ExecTrace, error) {
	if hook == nil || hook.entry == nil {
		return input, ExecTrace{}, fmt.Errorf("%w: compiled hook is nil", ErrRuntime)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	limits := hook.limits
	if limits.MaxSteps <= 0 {
		limits = DefaultLimits()
	}
	start := time.Now()
	deadline := start.Add(limits.MaxHookDuration)
	if contextDeadline, hasDeadline := ctx.Deadline(); hasDeadline && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if ctx.Err() != nil {
		return input, ExecTrace{Duration: time.Since(start)}, fmt.Errorf("%w: %v", ErrTimeout, ctx.Err())
	}
	imports := map[string]string{}
	for _, importSpec := range hook.file.Imports {
		path, err := strconv.Unquote(importSpec.Path.Value)
		if err != nil {
			continue
		}
		name := allowedImportPaths[path]
		if importSpec.Name != nil {
			name = importSpec.Name.Name
		}
		imports[name] = path
	}
	machine := &hookMachine{
		limits:      limits,
		context:     ctx,
		start:       start,
		deadline:    deadline,
		functions:   hook.functions,
		imports:     imports,
		sourceLines: hook.sourceLines,
		fileSet:     hook.fileSet,
	}
	if machine.fileSet == nil {
		machine.fileSet = token.NewFileSet()
	}
	root := contextToRuntime(input)
	parameterName := "ctx"
	if hook.entry.Type.Params != nil && len(hook.entry.Type.Params.List) == 1 && len(hook.entry.Type.Params.List[0].Names) == 1 {
		parameterName = hook.entry.Type.Params.List[0].Names[0].Name
	}
	machine.scopes = append(machine.scopes, map[string]any{parameterName: root})
	returnedValue, signal, runErr := machine.execStatements(hook.entry.Body.List)
	machine.trace.Steps = machine.steps
	machine.trace.MemoryBytes = machine.memoryBytes
	machine.trace.Duration = time.Since(start)
	if runErr != nil {
		return input, machine.trace, runErr
	}
	if time.Since(start) > limits.MaxHookDuration {
		return input, machine.trace, fmt.Errorf("%w: exceeded %s", ErrTimeout, limits.MaxHookDuration)
	}
	outputValue := any(root)
	entryReturnsValue := hook.entry.Type.Results != nil && len(hook.entry.Type.Results.List) > 0
	if signal == signalReturn && entryReturnsValue {
		outputValue = returnedValue
	}
	output, convertErr := runtimeToContext(outputValue)
	if convertErr != nil {
		return input, machine.trace, convertErr
	}
	if output.Phase == "" {
		output.Phase = input.Phase
	}
	return output, machine.trace, nil
}

// Run is an alias for Evaluate kept for callers that describe execution as
// running a compiled hook.
func (hook *CompiledHook) Run(ctx context.Context, input HookContext) (HookContext, ExecTrace, error) {
	return hook.Evaluate(ctx, input)
}

func contextToRuntime(input HookContext) map[string]any {
	requestHeaders := map[string]any{}
	for name, value := range input.Request.Headers {
		requestHeaders[name] = value
	}
	responseHeaders := map[string]any{}
	for name, value := range input.Response.Headers {
		responseHeaders[name] = value
	}
	return map[string]any{
		"Phase": input.Phase,
		"Request": map[string]any{
			"Method":  input.Request.Method,
			"URL":     input.Request.URL,
			"Host":    input.Request.Host,
			"Headers": requestHeaders,
			"Body":    input.Request.Body,
		},
		"Response": map[string]any{
			"Status":  int64(input.Response.Status),
			"Headers": responseHeaders,
			"Body":    input.Response.Body,
		},
	}
}

func runtimeToContext(value any) (HookContext, error) {
	root, ok := value.(map[string]any)
	if !ok {
		return HookContext{}, fmt.Errorf("%w: hook must return HookContext", ErrRuntime)
	}
	output := HookContext{Phase: valueAsString(root["Phase"])}
	if request, ok := root["Request"].(map[string]any); ok {
		output.Request = HookRequest{
			Method:  valueAsString(request["Method"]),
			URL:     valueAsString(request["URL"]),
			Host:    valueAsString(request["Host"]),
			Headers: runtimeHeaders(request["Headers"]),
			Body:    valueAsString(request["Body"]),
		}
	}
	if response, ok := root["Response"].(map[string]any); ok {
		output.Response = HookResponse{
			Status:  int(valueAsInt(response["Status"])),
			Headers: runtimeHeaders(response["Headers"]),
			Body:    valueAsString(response["Body"]),
		}
	}
	return output, nil
}

func runtimeHeaders(value any) map[string]string {
	out := map[string]string{}
	switch typed := value.(type) {
	case map[string]any:
		for name, headerValue := range typed {
			out[name] = valueAsString(headerValue)
		}
	case map[string]string:
		for name, headerValue := range typed {
			out[name] = headerValue
		}
	}
	return out
}

func valueAsString(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case []byte:
		return string(typed)
	case nil:
		return ""
	case runtimeErrorValue:
		return typed.message
	case int64:
		return strconv.FormatInt(typed, 10)
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(typed)
	default:
		return fmt.Sprint(value)
	}
}

func valueAsInt(value any) int64 {
	switch typed := value.(type) {
	case int64:
		return typed
	case float64:
		return int64(typed)
	case int:
		return int64(typed)
	case string:
		parsed, _ := strconv.ParseInt(strings.TrimSpace(typed), 10, 64)
		return parsed
	case bool:
		if typed {
			return 1
		}
		return 0
	default:
		return 0
	}
}

func valueAsFloat(value any) (float64, bool) {
	switch typed := value.(type) {
	case int64:
		return float64(typed), true
	case float64:
		return typed, true
	case int:
		return float64(typed), true
	default:
		return 0, false
	}
}

func valueAsBool(value any) bool {
	switch typed := value.(type) {
	case bool:
		return typed
	case int64:
		return typed != 0
	case float64:
		return typed != 0
	case string:
		parsed, err := strconv.ParseBool(typed)
		return err == nil && parsed
	case nil:
		return false
	default:
		return true
	}
}

func (machine *hookMachine) consumeStep() error {
	if machine.steps >= machine.limits.MaxSteps {
		return fmt.Errorf("%w: reached %d steps", ErrStepLimit, machine.limits.MaxSteps)
	}
	machine.steps++
	if machine.context.Err() != nil {
		return fmt.Errorf("%w: %v", ErrTimeout, machine.context.Err())
	}
	if machine.steps&31 == 0 && time.Now().After(machine.deadline) {
		return fmt.Errorf("%w: exceeded %s", ErrTimeout, machine.limits.MaxHookDuration)
	}
	return nil
}

func (machine *hookMachine) chargeMemory(byteCount int64) error {
	if byteCount <= 0 {
		return nil
	}
	if byteCount > math.MaxInt64-machine.memoryBytes || machine.memoryBytes+byteCount > machine.limits.MaxMemoryBytes {
		return fmt.Errorf("%w: request exceeds %d bytes", ErrMemoryLimit, machine.limits.MaxMemoryBytes)
	}
	machine.memoryBytes += byteCount
	return nil
}

func (machine *hookMachine) chargeStringSize(byteCount int64) error {
	if byteCount > machine.limits.MaxStringBytes {
		return fmt.Errorf("%w: string exceeds %d bytes", ErrStringLimit, machine.limits.MaxStringBytes)
	}
	return machine.chargeMemory(byteCount)
}

func (machine *hookMachine) recordTrace(statement ast.Stmt) int {
	if len(machine.trace.Entries) >= MaxTraceEntries {
		machine.trace.Truncated = true
		return -1
	}
	line := 0
	text := ""
	if statement != nil && machine.fileSet != nil {
		line = machine.fileSet.Position(statement.Pos()).Line
	}
	if line > 0 && line <= len(machine.sourceLines) {
		text = strings.TrimSpace(machine.sourceLines[line-1])
		if len(text) > 240 {
			text = text[:240] + "..."
		}
	}
	index := len(machine.trace.Entries)
	machine.trace.Entries = append(machine.trace.Entries, TraceEntry{
		Line:      line,
		Statement: text,
		Steps:     machine.steps,
	})
	return index
}

func (machine *hookMachine) setTraceDetail(index int, detail string) {
	if index < 0 || index >= len(machine.trace.Entries) {
		return
	}
	if len(detail) > 240 {
		detail = detail[:240] + "..."
	}
	machine.trace.Entries[index].Detail = detail
}

func (machine *hookMachine) pushScope() {
	machine.scopes = append(machine.scopes, map[string]any{})
}

func (machine *hookMachine) popScope() {
	if len(machine.scopes) <= 1 {
		return
	}
	machine.scopes = machine.scopes[:len(machine.scopes)-1]
}

func (machine *hookMachine) lookupVariable(name string) (any, bool) {
	for index := len(machine.scopes) - 1; index >= 0; index-- {
		if value, exists := machine.scopes[index][name]; exists {
			return value, true
		}
	}
	return nil, false
}

func (machine *hookMachine) declareVariable(name string, value any) {
	if name == "_" {
		return
	}
	machine.scopes[len(machine.scopes)-1][name] = value
}

func (machine *hookMachine) assignVariable(name string, value any) error {
	if name == "_" {
		return nil
	}
	for index := len(machine.scopes) - 1; index >= 0; index-- {
		if _, exists := machine.scopes[index][name]; exists {
			machine.scopes[index][name] = value
			return nil
		}
	}
	return fmt.Errorf("%w: undefined variable %q", ErrRuntime, name)
}

func (machine *hookMachine) setVariable(name string, value any, define bool) error {
	if name == "_" {
		return nil
	}
	if define {
		machine.declareVariable(name, value)
		return nil
	}
	return machine.assignVariable(name, value)
}

func (machine *hookMachine) execStatements(statements []ast.Stmt) (any, vmSignal, error) {
	for _, statement := range statements {
		value, signal, err := machine.execStatement(statement)
		if err != nil {
			return nil, signalNone, err
		}
		if signal != signalNone {
			return value, signal, nil
		}
	}
	return nil, signalNone, nil
}

func (machine *hookMachine) execStatement(statement ast.Stmt) (any, vmSignal, error) {
	if statement == nil {
		return nil, signalNone, nil
	}
	if err := machine.consumeStep(); err != nil {
		return nil, signalNone, err
	}
	traceIndex := machine.recordTrace(statement)
	switch typed := statement.(type) {
	case *ast.BlockStmt:
		machine.pushScope()
		defer machine.popScope()
		return machine.execStatements(typed.List)
	case *ast.ExprStmt:
		_, err := machine.evalExpression(typed.X)
		return nil, signalNone, err
	case *ast.AssignStmt:
		_, signal, err := machine.execAssignment(typed)
		if err == nil && signal == signalNone {
			machine.setTraceDetail(traceIndex, machine.describeAssignment(typed))
		}
		return nil, signal, err
	case *ast.IncDecStmt:
		if err := machine.applyIncDec(typed); err != nil {
			return nil, signalNone, err
		}
		machine.setTraceDetail(traceIndex, formatExpression(typed.X))
		return nil, signalNone, nil
	case *ast.DeclStmt:
		if err := machine.execDeclaration(typed); err != nil {
			return nil, signalNone, err
		}
		return nil, signalNone, nil
	case *ast.IfStmt:
		return machine.execIf(typed)
	case *ast.ForStmt:
		return machine.execFor(typed)
	case *ast.RangeStmt:
		return machine.execRange(typed)
	case *ast.ReturnStmt:
		var value any
		if len(typed.Results) > 0 {
			evaluated, err := machine.evalExpression(typed.Results[0])
			if err != nil {
				return nil, signalNone, err
			}
			value = evaluated
		}
		machine.lastReturn = value
		machine.hasReturn = true
		return value, signalReturn, nil
	case *ast.BranchStmt:
		switch typed.Tok {
		case token.BREAK:
			return nil, signalBreak, nil
		case token.CONTINUE:
			return nil, signalContinue, nil
		default:
			return nil, signalNone, fmt.Errorf("%w: unsupported branch", ErrRuntime)
		}
	case *ast.EmptyStmt:
		return nil, signalNone, nil
	default:
		return nil, signalNone, fmt.Errorf("%w: unsupported statement %T", ErrRuntime, statement)
	}
}

func (machine *hookMachine) execIf(statement *ast.IfStmt) (any, vmSignal, error) {
	machine.pushScope()
	defer machine.popScope()
	if statement.Init != nil {
		if _, _, err := machine.execStatement(statement.Init); err != nil {
			return nil, signalNone, err
		}
	}
	condition, err := machine.evalExpression(statement.Cond)
	if err != nil {
		return nil, signalNone, err
	}
	if valueAsBool(condition) {
		return machine.execStatement(statement.Body)
	}
	if statement.Else != nil {
		return machine.execStatement(statement.Else)
	}
	return nil, signalNone, nil
}

func (machine *hookMachine) execFor(statement *ast.ForStmt) (any, vmSignal, error) {
	machine.pushScope()
	defer machine.popScope()
	if statement.Init != nil {
		if _, _, err := machine.execStatement(statement.Init); err != nil {
			return nil, signalNone, err
		}
	}
	for {
		if err := machine.consumeStep(); err != nil {
			return nil, signalNone, err
		}
		if statement.Cond != nil {
			condition, err := machine.evalExpression(statement.Cond)
			if err != nil {
				return nil, signalNone, err
			}
			if !valueAsBool(condition) {
				break
			}
		}
		value, signal, err := machine.execStatement(statement.Body)
		if err != nil {
			return nil, signalNone, err
		}
		if signal == signalReturn {
			return value, signalReturn, nil
		}
		if signal == signalBreak {
			break
		}
		if statement.Post != nil {
			if _, _, err := machine.execStatement(statement.Post); err != nil {
				return nil, signalNone, err
			}
		}
	}
	return nil, signalNone, nil
}

func (machine *hookMachine) execRange(statement *ast.RangeStmt) (any, vmSignal, error) {
	machine.pushScope()
	defer machine.popScope()
	collection, err := machine.evalExpression(statement.X)
	if err != nil {
		return nil, signalNone, err
	}
	type rangePair struct {
		key   any
		value any
	}
	var pairs []rangePair
	switch typed := collection.(type) {
	case map[string]any:
		if err := machine.chargeMemory(int64(len(typed)) * 32); err != nil {
			return nil, signalNone, err
		}
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			pairs = append(pairs, rangePair{key: key, value: typed[key]})
		}
	case []any:
		if err := machine.chargeMemory(int64(len(typed)) * 32); err != nil {
			return nil, signalNone, err
		}
		for index, value := range typed {
			pairs = append(pairs, rangePair{key: int64(index), value: value})
		}
	case []string:
		if err := machine.chargeMemory(int64(len(typed)) * 32); err != nil {
			return nil, signalNone, err
		}
		for index, value := range typed {
			pairs = append(pairs, rangePair{key: int64(index), value: value})
		}
	case []byte:
		if err := machine.chargeMemory(int64(len(typed)) * 32); err != nil {
			return nil, signalNone, err
		}
		for index, value := range typed {
			pairs = append(pairs, rangePair{key: int64(index), value: int64(value)})
		}
	case string:
		runeCount := utf8.RuneCountInString(typed)
		if err := machine.chargeMemory(int64(runeCount) * 32); err != nil {
			return nil, signalNone, err
		}
		byteIndex := 0
		for _, runeValue := range typed {
			pairs = append(pairs, rangePair{key: int64(byteIndex), value: int64(runeValue)})
			byteIndex += utf8.RuneLen(runeValue)
		}
	case nil:
	default:
		return nil, signalNone, fmt.Errorf("%w: cannot range over %T", ErrRuntime, collection)
	}
	for _, pair := range pairs {
		if err := machine.consumeStep(); err != nil {
			return nil, signalNone, err
		}
		define := statement.Tok == token.DEFINE
		if statement.Key != nil {
			if identifier, ok := statement.Key.(*ast.Ident); ok {
				if err := machine.setVariable(identifier.Name, pair.key, define); err != nil {
					return nil, signalNone, err
				}
			} else {
				return nil, signalNone, fmt.Errorf("%w: unsupported range key target", ErrRuntime)
			}
		}
		if statement.Value != nil {
			if identifier, ok := statement.Value.(*ast.Ident); ok {
				if err := machine.setVariable(identifier.Name, pair.value, define); err != nil {
					return nil, signalNone, err
				}
			} else {
				return nil, signalNone, fmt.Errorf("%w: unsupported range value target", ErrRuntime)
			}
		}
		value, signal, err := machine.execStatement(statement.Body)
		if err != nil {
			return nil, signalNone, err
		}
		if signal == signalReturn {
			return value, signalReturn, nil
		}
		if signal == signalBreak {
			break
		}
	}
	return nil, signalNone, nil
}

func (machine *hookMachine) execDeclaration(declaration *ast.DeclStmt) error {
	genDecl, ok := declaration.Decl.(*ast.GenDecl)
	if !ok {
		return fmt.Errorf("%w: unsupported declaration", ErrRuntime)
	}
	for _, specification := range genDecl.Specs {
		valueSpec, ok := specification.(*ast.ValueSpec)
		if !ok {
			return fmt.Errorf("%w: unsupported declaration spec", ErrRuntime)
		}
		for index, name := range valueSpec.Names {
			var value any
			if index < len(valueSpec.Values) {
				evaluated, err := machine.evalExpression(valueSpec.Values[index])
				if err != nil {
					return err
				}
				value = evaluated
			} else if valueSpec.Type != nil {
				value = machine.defaultValueForType(valueSpec.Type)
			}
			machine.declareVariable(name.Name, value)
		}
	}
	return nil
}

func (machine *hookMachine) defaultValueForType(expression ast.Expr) any {
	switch typed := expression.(type) {
	case *ast.Ident:
		switch typed.Name {
		case "string":
			return ""
		case "bool":
			return false
		case "int", "int64", "byte", "rune":
			return int64(0)
		case "float64":
			return float64(0)
		}
	case *ast.ArrayType:
		return []any{}
	case *ast.MapType:
		return map[string]any{}
	}
	return nil
}

func (machine *hookMachine) execAssignment(statement *ast.AssignStmt) (any, vmSignal, error) {
	if statement.Tok == token.DEFINE {
		values, err := machine.evaluateAssignmentValues(statement.Rhs, len(statement.Lhs))
		if err != nil {
			return nil, signalNone, err
		}
		for index, target := range statement.Lhs {
			identifier, ok := target.(*ast.Ident)
			if !ok {
				return nil, signalNone, fmt.Errorf("%w: := target must be an identifier", ErrRuntime)
			}
			machine.declareVariable(identifier.Name, values[index])
		}
		return nil, signalNone, nil
	}
	values, err := machine.evaluateAssignmentValues(statement.Rhs, len(statement.Lhs))
	if err != nil {
		return nil, signalNone, err
	}
	for index, target := range statement.Lhs {
		value := values[index]
		if statement.Tok != token.ASSIGN {
			current, err := machine.evalExpression(target)
			if err != nil {
				return nil, signalNone, err
			}
			value, err = machine.applyBinaryValue(statement.Tok, current, value)
			if err != nil {
				return nil, signalNone, err
			}
		}
		if err := machine.assignTarget(target, value); err != nil {
			return nil, signalNone, err
		}
	}
	return nil, signalNone, nil
}

func (machine *hookMachine) evaluateAssignmentValues(expressions []ast.Expr, targetCount int) ([]any, error) {
	if len(expressions) == 1 && targetCount > 1 {
		evaluated, err := machine.evalExpression(expressions[0])
		if err != nil {
			return nil, err
		}
		tuple, isTuple := evaluated.(tupleValue)
		if !isTuple || len(tuple) < targetCount {
			return nil, fmt.Errorf("%w: assignment count mismatch", ErrRuntime)
		}
		return tuple, nil
	}
	if len(expressions) != targetCount {
		return nil, fmt.Errorf("%w: assignment count mismatch", ErrRuntime)
	}
	values := make([]any, len(expressions))
	for index, expression := range expressions {
		evaluated, err := machine.evalExpression(expression)
		if err != nil {
			return nil, err
		}
		values[index] = evaluated
	}
	return values, nil
}

func (machine *hookMachine) applyIncDec(statement *ast.IncDecStmt) error {
	current, err := machine.evalExpression(statement.X)
	if err != nil {
		return err
	}
	delta := int64(1)
	if statement.Tok == token.DEC {
		delta = -1
	}
	next, err := machine.applyBinaryValue(token.ADD, current, delta)
	if err != nil {
		return err
	}
	return machine.assignTarget(statement.X, next)
}

func (machine *hookMachine) assignTarget(target ast.Expr, value any) error {
	switch typed := target.(type) {
	case *ast.Ident:
		return machine.assignVariable(typed.Name, value)
	case *ast.SelectorExpr:
		container, err := machine.evalExpression(typed.X)
		if err != nil {
			return err
		}
		object, ok := container.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: cannot assign field %s on %T", ErrRuntime, typed.Sel.Name, container)
		}
		object[typed.Sel.Name] = value
		return nil
	case *ast.IndexExpr:
		container, err := machine.evalExpression(typed.X)
		if err != nil {
			return err
		}
		key, err := machine.evalExpression(typed.Index)
		if err != nil {
			return err
		}
		if container == nil {
			if selector, isSelector := typed.X.(*ast.SelectorExpr); isSelector {
				created := map[string]any{}
				if err := machine.chargeMemory(64); err != nil {
					return err
				}
				created[valueAsString(key)] = value
				return machine.assignTarget(selector, created)
			}
			return fmt.Errorf("%w: cannot index nil", ErrRuntime)
		}
		switch typedContainer := container.(type) {
		case map[string]any:
			keyString := valueAsString(key)
			if _, exists := typedContainer[keyString]; !exists {
				if err := machine.chargeMemory(64); err != nil {
					return err
				}
			}
			typedContainer[keyString] = value
			return nil
		case []any:
			index := int(valueAsInt(key))
			if index < 0 || index >= len(typedContainer) {
				return fmt.Errorf("%w: index out of range", ErrRuntime)
			}
			typedContainer[index] = value
			return nil
		case []byte:
			index := int(valueAsInt(key))
			if index < 0 || index >= len(typedContainer) {
				return fmt.Errorf("%w: index out of range", ErrRuntime)
			}
			typedContainer[index] = byte(valueAsInt(value))
			return nil
		default:
			return fmt.Errorf("%w: cannot assign index on %T", ErrRuntime, container)
		}
	default:
		return fmt.Errorf("%w: unsupported assignment target", ErrRuntime)
	}
}

func (machine *hookMachine) describeAssignment(statement *ast.AssignStmt) string {
	if len(statement.Lhs) == 0 {
		return ""
	}
	if statement.Tok == token.DEFINE {
		names := make([]string, 0, len(statement.Lhs))
		for _, target := range statement.Lhs {
			if identifier, ok := target.(*ast.Ident); ok {
				names = append(names, identifier.Name)
			}
		}
		return "declare " + strings.Join(names, ", ")
	}
	return "assign " + formatExpression(statement.Lhs[0])
}

func formatExpression(expression ast.Expr) string {
	switch typed := expression.(type) {
	case *ast.Ident:
		return typed.Name
	case *ast.SelectorExpr:
		return formatExpression(typed.X) + "." + typed.Sel.Name
	case *ast.IndexExpr:
		return formatExpression(typed.X) + "[...]"
	case *ast.BasicLit:
		if len(typed.Value) > 80 {
			return typed.Value[:80] + "..."
		}
		return typed.Value
	case *ast.CallExpr:
		return "call " + formatExpression(typed.Fun)
	default:
		return "expression"
	}
}
func (machine *hookMachine) evalExpression(expression ast.Expr) (any, error) {
	switch typed := expression.(type) {
	case *ast.Ident:
		switch typed.Name {
		case "true":
			return true, nil
		case "false":
			return false, nil
		case "nil":
			return nil, nil
		}
		if value, exists := machine.lookupVariable(typed.Name); exists {
			return value, nil
		}
		if machine.functions[typed.Name] != nil {
			return nil, fmt.Errorf("%w: function %q is not a value", ErrRuntime, typed.Name)
		}
		return nil, fmt.Errorf("%w: undefined identifier %q", ErrRuntime, typed.Name)
	case *ast.BasicLit:
		return machine.evalBasicLiteral(typed)
	case *ast.ParenExpr:
		return machine.evalExpression(typed.X)
	case *ast.SelectorExpr:
		if leftIdent, isIdent := typed.X.(*ast.Ident); isIdent {
			if _, imported := machine.imports[leftIdent.Name]; imported {
				return nil, fmt.Errorf("%w: package %q cannot be used as a value", ErrRuntime, leftIdent.Name)
			}
		}
		container, err := machine.evalExpression(typed.X)
		if err != nil {
			return nil, err
		}
		if object, ok := container.(map[string]any); ok {
			return object[typed.Sel.Name], nil
		}
		if regexpInstance, ok := container.(*regexpValue); ok && typed.Sel.Name == "String" {
			return regexpInstance.pattern, nil
		}
		return nil, fmt.Errorf("%w: cannot select %s on %T", ErrRuntime, typed.Sel.Name, container)
	case *ast.IndexExpr:
		container, err := machine.evalExpression(typed.X)
		if err != nil {
			return nil, err
		}
		key, err := machine.evalExpression(typed.Index)
		if err != nil {
			return nil, err
		}
		return indexValue(container, key)
	case *ast.SliceExpr:
		return machine.evalSlice(typed)
	case *ast.CompositeLit:
		return machine.evalCompositeLit(typed)
	case *ast.UnaryExpr:
		value, err := machine.evalExpression(typed.X)
		if err != nil {
			return nil, err
		}
		return machine.applyUnary(typed.Op, value)
	case *ast.BinaryExpr:
		return machine.evalBinary(typed)
	case *ast.CallExpr:
		return machine.evalCall(typed)
	case *ast.TypeAssertExpr:
		return machine.evalTypeAssertion(typed)
	default:
		return nil, fmt.Errorf("%w: unsupported expression %T", ErrRuntime, expression)
	}
}

func (machine *hookMachine) evalBasicLiteral(literal *ast.BasicLit) (any, error) {
	switch literal.Kind {
	case token.INT:
		parsed, err := strconv.ParseInt(strings.ReplaceAll(literal.Value, "_", ""), 0, 64)
		if err != nil {
			if parsedFloat, floatErr := strconv.ParseFloat(strings.ReplaceAll(literal.Value, "_", ""), 64); floatErr == nil {
				return parsedFloat, nil
			}
			return nil, fmt.Errorf("%w: invalid integer %q", ErrRuntime, literal.Value)
		}
		return parsed, nil
	case token.FLOAT:
		parsed, err := strconv.ParseFloat(strings.ReplaceAll(literal.Value, "_", ""), 64)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid float %q", ErrRuntime, literal.Value)
		}
		return parsed, nil
	case token.STRING:
		unquoted, err := strconv.Unquote(literal.Value)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid string literal", ErrRuntime)
		}
		if err := machine.chargeStringSize(int64(len(unquoted))); err != nil {
			return nil, err
		}
		return unquoted, nil
	case token.CHAR:
		unquoted, err := strconv.Unquote(literal.Value)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid rune literal", ErrRuntime)
		}
		runeValue, _ := utf8.DecodeRuneInString(unquoted)
		return int64(runeValue), nil
	default:
		return nil, fmt.Errorf("%w: unsupported literal", ErrRuntime)
	}
}

func (machine *hookMachine) applyUnary(operator token.Token, value any) (any, error) {
	switch operator {
	case token.NOT:
		return !valueAsBool(value), nil
	case token.SUB:
		if number, ok := value.(int64); ok {
			return -number, nil
		}
		if number, ok := value.(float64); ok {
			return -number, nil
		}
		return nil, fmt.Errorf("%w: invalid negation", ErrRuntime)
	case token.ADD:
		if _, ok := value.(int64); ok {
			return value, nil
		}
		if _, ok := value.(float64); ok {
			return value, nil
		}
		return nil, fmt.Errorf("%w: invalid unary plus", ErrRuntime)
	default:
		return nil, fmt.Errorf("%w: unsupported unary operator %s", ErrRuntime, operator)
	}
}

func indexValue(container, key any) (any, error) {
	switch typed := container.(type) {
	case map[string]any:
		return typed[valueAsString(key)], nil
	case map[string]string:
		return typed[valueAsString(key)], nil
	case []any:
		index := int(valueAsInt(key))
		if index < 0 || index >= len(typed) {
			return nil, fmt.Errorf("%w: index out of range", ErrRuntime)
		}
		return typed[index], nil
	case []string:
		index := int(valueAsInt(key))
		if index < 0 || index >= len(typed) {
			return nil, fmt.Errorf("%w: index out of range", ErrRuntime)
		}
		return typed[index], nil
	case []byte:
		index := int(valueAsInt(key))
		if index < 0 || index >= len(typed) {
			return nil, fmt.Errorf("%w: index out of range", ErrRuntime)
		}
		return int64(typed[index]), nil
	case string:
		index := int(valueAsInt(key))
		if index < 0 || index >= len(typed) {
			return nil, fmt.Errorf("%w: index out of range", ErrRuntime)
		}
		return int64(typed[index]), nil
	case nil:
		return nil, nil
	default:
		return nil, fmt.Errorf("%w: cannot index %T", ErrRuntime, container)
	}
}

func (machine *hookMachine) evalSlice(expression *ast.SliceExpr) (any, error) {
	container, err := machine.evalExpression(expression.X)
	if err != nil {
		return nil, err
	}
	length := 0
	switch typed := container.(type) {
	case string:
		length = len(typed)
	case []byte:
		length = len(typed)
	case []any:
		length = len(typed)
	case []string:
		length = len(typed)
	default:
		return nil, fmt.Errorf("%w: cannot slice %T", ErrRuntime, container)
	}
	low := 0
	high := length
	if expression.Low != nil {
		value, evalErr := machine.evalExpression(expression.Low)
		if evalErr != nil {
			return nil, evalErr
		}
		low = int(valueAsInt(value))
	}
	if expression.High != nil {
		value, evalErr := machine.evalExpression(expression.High)
		if evalErr != nil {
			return nil, evalErr
		}
		high = int(valueAsInt(value))
	}
	if low < 0 || high < low || high > length {
		return nil, fmt.Errorf("%w: slice bounds out of range", ErrRuntime)
	}
	switch typed := container.(type) {
	case string:
		result := typed[low:high]
		if err := machine.chargeStringSize(int64(len(result))); err != nil {
			return nil, err
		}
		return result, nil
	case []byte:
		if err := machine.chargeMemory(int64(high - low)); err != nil {
			return nil, err
		}
		return append([]byte(nil), typed[low:high]...), nil
	case []any:
		if err := machine.chargeMemory(int64(high-low) * 32); err != nil {
			return nil, err
		}
		return append([]any(nil), typed[low:high]...), nil
	case []string:
		if err := machine.chargeMemory(int64(high-low) * 32); err != nil {
			return nil, err
		}
		result := make([]any, high-low)
		for index := low; index < high; index++ {
			result[index-low] = typed[index]
		}
		return result, nil
	}
	return nil, fmt.Errorf("%w: cannot slice %T", ErrRuntime, container)
}

func (machine *hookMachine) evalCompositeLit(expression *ast.CompositeLit) (any, error) {
	switch typed := expression.Type.(type) {
	case *ast.MapType:
		if err := machine.chargeMemory(int64(len(expression.Elts)) * 64); err != nil {
			return nil, err
		}
		result := map[string]any{}
		for _, element := range expression.Elts {
			keyValue, isKeyValue := element.(*ast.KeyValueExpr)
			if !isKeyValue {
				return nil, fmt.Errorf("%w: map literal needs key/value pairs", ErrRuntime)
			}
			key, err := machine.evalExpression(keyValue.Key)
			if err != nil {
				return nil, err
			}
			value, err := machine.evalExpression(keyValue.Value)
			if err != nil {
				return nil, err
			}
			result[valueAsString(key)] = value
		}
		return result, nil
	case *ast.ArrayType:
		if err := machine.chargeMemory(int64(len(expression.Elts)) * 32); err != nil {
			return nil, err
		}
		if identifier, isIdent := typed.Elt.(*ast.Ident); isIdent && identifier.Name == "byte" {
			bytesValue := make([]byte, 0, len(expression.Elts))
			for _, element := range expression.Elts {
				value, err := machine.evalExpression(element)
				if err != nil {
					return nil, err
				}
				bytesValue = append(bytesValue, byte(valueAsInt(value)))
			}
			return bytesValue, nil
		}
		result := make([]any, 0, len(expression.Elts))
		for _, element := range expression.Elts {
			value, err := machine.evalExpression(element)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		return result, nil
	case *ast.StructType:
		if err := machine.chargeMemory(int64(len(expression.Elts)) * 64); err != nil {
			return nil, err
		}
		result := map[string]any{}
		for index, element := range expression.Elts {
			keyValue, isKeyValue := element.(*ast.KeyValueExpr)
			if isKeyValue {
				key, err := machine.evalExpression(keyValue.Key)
				if err != nil {
					return nil, err
				}
				value, err := machine.evalExpression(keyValue.Value)
				if err != nil {
					return nil, err
				}
				result[valueAsString(key)] = value
				continue
			}
			value, err := machine.evalExpression(element)
			if err != nil {
				return nil, err
			}
			result[fmt.Sprintf("Field%d", index)] = value
		}
		return result, nil
	case nil:
		if err := machine.chargeMemory(int64(len(expression.Elts)) * 32); err != nil {
			return nil, err
		}
		result := make([]any, 0, len(expression.Elts))
		for _, element := range expression.Elts {
			value, err := machine.evalExpression(element)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		return result, nil
	default:
		return nil, fmt.Errorf("%w: unsupported composite literal", ErrRuntime)
	}
}

func (machine *hookMachine) evalBinary(expression *ast.BinaryExpr) (any, error) {
	if expression.Op == token.LAND || expression.Op == token.LOR {
		left, err := machine.evalExpression(expression.X)
		if err != nil {
			return nil, err
		}
		leftBool := valueAsBool(left)
		if expression.Op == token.LAND && !leftBool {
			return false, nil
		}
		if expression.Op == token.LOR && leftBool {
			return true, nil
		}
		right, err := machine.evalExpression(expression.Y)
		if err != nil {
			return nil, err
		}
		return valueAsBool(right), nil
	}
	left, err := machine.evalExpression(expression.X)
	if err != nil {
		return nil, err
	}
	right, err := machine.evalExpression(expression.Y)
	if err != nil {
		return nil, err
	}
	return machine.applyBinaryValue(expression.Op, left, right)
}

func (machine *hookMachine) applyBinaryValue(operator token.Token, left, right any) (any, error) {
	switch operator {
	case token.EQL:
		return valuesEqual(left, right), nil
	case token.NEQ:
		return !valuesEqual(left, right), nil
	case token.LSS, token.LEQ, token.GTR, token.GEQ:
		return compareValues(operator, left, right)
	case token.ADD:
		if leftString, ok := left.(string); ok {
			rightString := valueAsString(right)
			newLength := int64(len(leftString)) + int64(len(rightString))
			if err := machine.chargeMemory(newLength); err != nil {
				return nil, err
			}
			if newLength > machine.limits.MaxStringBytes {
				return nil, fmt.Errorf("%w: string exceeds %d bytes", ErrStringLimit, machine.limits.MaxStringBytes)
			}
			return leftString + rightString, nil
		}
		if leftBytes, ok := left.([]byte); ok {
			rightString := valueAsString(right)
			newLength := int64(len(leftBytes) + len(rightString))
			if err := machine.chargeMemory(newLength); err != nil {
				return nil, err
			}
			if newLength > machine.limits.MaxStringBytes {
				return nil, fmt.Errorf("%w: bytes exceed %d bytes", ErrStringLimit, machine.limits.MaxStringBytes)
			}
			return append(append([]byte(nil), leftBytes...), []byte(rightString)...), nil
		}
		return numericBinary(operator, left, right)
	case token.SUB, token.MUL, token.QUO, token.REM:
		return numericBinary(operator, left, right)
	case token.AND, token.OR, token.XOR, token.SHL, token.SHR:
		leftInt, leftOK := left.(int64)
		rightInt, rightOK := right.(int64)
		if !leftOK || !rightOK {
			return nil, fmt.Errorf("%w: bitwise operators require integers", ErrRuntime)
		}
		switch operator {
		case token.AND:
			return leftInt & rightInt, nil
		case token.OR:
			return leftInt | rightInt, nil
		case token.XOR:
			return leftInt ^ rightInt, nil
		case token.SHL:
			if rightInt < 0 || rightInt > 62 {
				return nil, fmt.Errorf("%w: shift out of range", ErrRuntime)
			}
			return leftInt << uint(rightInt), nil
		case token.SHR:
			if rightInt < 0 || rightInt > 62 {
				return nil, fmt.Errorf("%w: shift out of range", ErrRuntime)
			}
			return leftInt >> uint(rightInt), nil
		}
	}
	return nil, fmt.Errorf("%w: unsupported operator %s", ErrRuntime, operator)
}

func numericBinary(operator token.Token, left, right any) (any, error) {
	leftInt, leftIsInt := left.(int64)
	rightInt, rightIsInt := right.(int64)
	if leftIsInt && rightIsInt {
		switch operator {
		case token.ADD:
			return leftInt + rightInt, nil
		case token.SUB:
			return leftInt - rightInt, nil
		case token.MUL:
			return leftInt * rightInt, nil
		case token.QUO:
			if rightInt == 0 {
				return nil, fmt.Errorf("%w: division by zero", ErrRuntime)
			}
			return leftInt / rightInt, nil
		case token.REM:
			if rightInt == 0 {
				return nil, fmt.Errorf("%w: division by zero", ErrRuntime)
			}
			return leftInt % rightInt, nil
		}
	}
	leftFloat, leftOK := valueAsFloat(left)
	rightFloat, rightOK := valueAsFloat(right)
	if !leftOK || !rightOK {
		return nil, fmt.Errorf("%w: arithmetic requires numbers", ErrRuntime)
	}
	switch operator {
	case token.ADD:
		return leftFloat + rightFloat, nil
	case token.SUB:
		return leftFloat - rightFloat, nil
	case token.MUL:
		return leftFloat * rightFloat, nil
	case token.QUO:
		if rightFloat == 0 {
			return nil, fmt.Errorf("%w: division by zero", ErrRuntime)
		}
		return leftFloat / rightFloat, nil
	default:
		return nil, fmt.Errorf("%w: unsupported numeric operator %s", ErrRuntime, operator)
	}
}

func valuesEqual(left, right any) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	if leftFloat, leftOK := valueAsFloat(left); leftOK {
		if rightFloat, rightOK := valueAsFloat(right); rightOK {
			return leftFloat == rightFloat
		}
	}
	switch typedLeft := left.(type) {
	case string:
		if typedRight, ok := right.(string); ok {
			return typedLeft == typedRight
		}
		if typedRight, ok := right.([]byte); ok {
			return typedLeft == string(typedRight)
		}
	case []byte:
		if typedRight, ok := right.([]byte); ok {
			return bytes.Equal(typedLeft, typedRight)
		}
		if typedRight, ok := right.(string); ok {
			return string(typedLeft) == typedRight
		}
	case bool:
		if typedRight, ok := right.(bool); ok {
			return typedLeft == typedRight
		}
	case runtimeErrorValue:
		_, ok := right.(runtimeErrorValue)
		return false && ok
	}
	return false
}

func compareValues(operator token.Token, left, right any) (bool, error) {
	if leftString, ok := left.(string); ok {
		rightString := valueAsString(right)
		switch operator {
		case token.LSS:
			return leftString < rightString, nil
		case token.LEQ:
			return leftString <= rightString, nil
		case token.GTR:
			return leftString > rightString, nil
		case token.GEQ:
			return leftString >= rightString, nil
		}
	}
	leftFloat, leftOK := valueAsFloat(left)
	rightFloat, rightOK := valueAsFloat(right)
	if !leftOK || !rightOK {
		return false, fmt.Errorf("%w: values are not ordered", ErrRuntime)
	}
	switch operator {
	case token.LSS:
		return leftFloat < rightFloat, nil
	case token.LEQ:
		return leftFloat <= rightFloat, nil
	case token.GTR:
		return leftFloat > rightFloat, nil
	case token.GEQ:
		return leftFloat >= rightFloat, nil
	}
	return false, fmt.Errorf("%w: unsupported comparison", ErrRuntime)
}

func (machine *hookMachine) evalTypeAssertion(expression *ast.TypeAssertExpr) (any, error) {
	value, err := machine.evalExpression(expression.X)
	if err != nil {
		return nil, err
	}
	typeName := ""
	if identifier, ok := expression.Type.(*ast.Ident); ok {
		typeName = identifier.Name
	}
	switch typeName {
	case "string":
		if typed, ok := value.(string); ok {
			return typed, nil
		}
	case "int", "int64":
		if typed, ok := value.(int64); ok {
			return typed, nil
		}
	case "float64":
		if typed, ok := value.(float64); ok {
			return typed, nil
		}
		if typed, ok := value.(int64); ok {
			return float64(typed), nil
		}
	case "bool":
		if typed, ok := value.(bool); ok {
			return typed, nil
		}
	case "any", "interface{}", "":
		return value, nil
	}
	return nil, fmt.Errorf("%w: type assertion failed", ErrRuntime)
}
func (machine *hookMachine) evalCall(call *ast.CallExpr) (any, error) {
	if call.Fun == nil {
		return nil, fmt.Errorf("%w: invalid call", ErrRuntime)
	}
	if err := machine.consumeStep(); err != nil {
		return nil, err
	}
	if identifier, isIdent := call.Fun.(*ast.Ident); isIdent {
		if machine.functions[identifier.Name] != nil {
			return machine.callUserFunction(identifier.Name, call.Args)
		}
		return machine.callBuiltin(identifier.Name, call)
	}
	if arrayType, isArray := call.Fun.(*ast.ArrayType); isArray {
		return machine.callSliceConversion(arrayType, call)
	}
	if _, isMap := call.Fun.(*ast.MapType); isMap {
		return nil, fmt.Errorf("%w: map conversion is not supported", ErrRuntime)
	}
	if selector, isSelector := call.Fun.(*ast.SelectorExpr); isSelector {
		root, parts, hasChain := selectorChain(selector)
		if hasChain {
			if path, isPackage := machine.imports[root]; isPackage {
				if path == "encoding/base64" {
					if len(parts) != 2 {
						return nil, fmt.Errorf("%w: invalid base64 call", ErrRuntime)
					}
					encoding := allowedBase64Encodings[parts[0]]
					if encoding == nil {
						return nil, fmt.Errorf("%w: unknown base64 encoding", ErrRuntime)
					}
					return machine.callBase64(encodingValue{encoding: encoding}, parts[1], call.Args)
				}
				if len(parts) != 1 {
					return nil, fmt.Errorf("%w: invalid package call", ErrRuntime)
				}
				return machine.callPackageFunction(path, parts[0], call.Args)
			}
		}
		receiver, err := machine.evalExpression(selector.X)
		if err != nil {
			return nil, err
		}
		return machine.callMethod(receiver, selector.Sel.Name, call.Args)
	}
	return nil, fmt.Errorf("%w: unsupported call expression", ErrRuntime)
}

func (machine *hookMachine) callUserFunction(name string, argumentExpressions []ast.Expr) (any, error) {
	function := machine.functions[name]
	if function == nil {
		return nil, fmt.Errorf("%w: unknown function %q", ErrRuntime, name)
	}
	if machine.recursionDepth >= machine.limits.MaxRecursionDepth {
		return nil, fmt.Errorf("%w: depth exceeds %d", ErrRecursionLimit, machine.limits.MaxRecursionDepth)
	}
	arguments := make([]any, 0, len(argumentExpressions))
	for _, argumentExpression := range argumentExpressions {
		value, err := machine.evalExpression(argumentExpression)
		if err != nil {
			return nil, err
		}
		arguments = append(arguments, value)
	}
	parameterNames := []string{}
	if function.Type.Params != nil {
		for _, field := range function.Type.Params.List {
			for _, name := range field.Names {
				parameterNames = append(parameterNames, name.Name)
			}
		}
	}
	if len(arguments) > len(parameterNames) {
		return nil, fmt.Errorf("%w: too many arguments for %s", ErrRuntime, name)
	}
	machine.recursionDepth++
	machine.pushScope()
	for index, parameterName := range parameterNames {
		var argument any
		if index < len(arguments) {
			argument = arguments[index]
		}
		machine.scopes[len(machine.scopes)-1][parameterName] = argument
	}
	value, signal, err := machine.execStatements(function.Body.List)
	machine.popScope()
	machine.recursionDepth--
	if err != nil {
		return nil, err
	}
	if signal == signalReturn {
		return value, nil
	}
	return nil, nil
}

func (machine *hookMachine) callBuiltin(name string, call *ast.CallExpr) (any, error) {
	switch name {
	case "len":
		if len(call.Args) != 1 {
			return nil, fmt.Errorf("%w: len needs one argument", ErrRuntime)
		}
		value, err := machine.evalExpression(call.Args[0])
		if err != nil {
			return nil, err
		}
		return lengthOf(value), nil
	case "append":
		return machine.evalAppend(call.Args)
	case "make":
		return machine.evalMake(call.Args)
	case "delete":
		if len(call.Args) != 2 {
			return nil, fmt.Errorf("%w: delete needs two arguments", ErrRuntime)
		}
		container, err := machine.evalExpression(call.Args[0])
		if err != nil {
			return nil, err
		}
		key, err := machine.evalExpression(call.Args[1])
		if err != nil {
			return nil, err
		}
		if object, ok := container.(map[string]any); ok {
			delete(object, valueAsString(key))
		}
		return nil, nil
	case "string", "int", "int64", "float64", "bool", "byte", "rune":
		if len(call.Args) != 1 {
			return nil, fmt.Errorf("%w: conversion needs one argument", ErrRuntime)
		}
		value, err := machine.evalExpression(call.Args[0])
		if err != nil {
			return nil, err
		}
		return machine.convertBuiltin(name, value)
	default:
		return nil, fmt.Errorf("%w: call to %q is not allowed", ErrRuntime, name)
	}
}

func lengthOf(value any) int64 {
	switch typed := value.(type) {
	case string:
		return int64(len(typed))
	case []byte:
		return int64(len(typed))
	case []any:
		return int64(len(typed))
	case []string:
		return int64(len(typed))
	case map[string]any:
		return int64(len(typed))
	case map[string]string:
		return int64(len(typed))
	default:
		return 0
	}
}

func (machine *hookMachine) convertBuiltin(name string, value any) (any, error) {
	switch name {
	case "string":
		var result string
		switch typed := value.(type) {
		case int64:
			result = string(rune(typed))
		case []byte:
			result = string(typed)
		default:
			result = valueAsString(value)
		}
		if err := machine.chargeStringSize(int64(len(result))); err != nil {
			return nil, err
		}
		return result, nil
	case "int", "int64", "rune", "byte":
		return valueAsInt(value), nil
	case "float64":
		if number, ok := valueAsFloat(value); ok {
			return number, nil
		}
		return float64(0), nil
	case "bool":
		return valueAsBool(value), nil
	default:
		return nil, fmt.Errorf("%w: unsupported conversion %s", ErrRuntime, name)
	}
}

func (machine *hookMachine) evalMake(arguments []ast.Expr) (any, error) {
	if len(arguments) == 0 {
		return nil, fmt.Errorf("%w: make needs a type", ErrRuntime)
	}
	length := int64(0)
	if len(arguments) > 1 {
		lengthValue, err := machine.evalExpression(arguments[1])
		if err != nil {
			return nil, err
		}
		length = valueAsInt(lengthValue)
		if length < 0 {
			return nil, fmt.Errorf("%w: negative make length", ErrRuntime)
		}
	}
	switch typed := arguments[0].(type) {
	case *ast.MapType:
		if length > 1024 {
			length = 1024
		}
		if err := machine.chargeMemory(length * 64); err != nil {
			return nil, err
		}
		return map[string]any{}, nil
	case *ast.ArrayType:
		if err := machine.chargeMemory(length * 32); err != nil {
			return nil, err
		}
		if identifier, ok := typed.Elt.(*ast.Ident); ok && identifier.Name == "byte" {
			if err := machine.chargeMemory(length); err != nil {
				return nil, err
			}
			if length > int64(math.MaxInt) {
				return nil, fmt.Errorf("%w: make length too large", ErrRuntime)
			}
			return make([]byte, int(length)), nil
		}
		if length > int64(math.MaxInt) {
			return nil, fmt.Errorf("%w: make length too large", ErrRuntime)
		}
		return make([]any, int(length)), nil
	default:
		return nil, fmt.Errorf("%w: unsupported make type", ErrRuntime)
	}
}

func (machine *hookMachine) evalAppend(arguments []ast.Expr) (any, error) {
	if len(arguments) < 1 {
		return nil, fmt.Errorf("%w: append needs a slice", ErrRuntime)
	}
	base, err := machine.evalExpression(arguments[0])
	if err != nil {
		return nil, err
	}
	additions := make([]any, 0, len(arguments)-1)
	for _, argument := range arguments[1:] {
		value, err := machine.evalExpression(argument)
		if err != nil {
			return nil, err
		}
		additions = append(additions, value)
	}
	switch typed := base.(type) {
	case []byte:
		newLength := int64(len(typed) + len(additions))
		if err := machine.chargeMemory(newLength); err != nil {
			return nil, err
		}
		if newLength > machine.limits.MaxStringBytes {
			return nil, fmt.Errorf("%w: bytes exceed %d bytes", ErrStringLimit, machine.limits.MaxStringBytes)
		}
		result := append([]byte(nil), typed...)
		for _, addition := range additions {
			result = append(result, byte(valueAsInt(addition)))
		}
		return result, nil
	case []any:
		newLength := int64(len(typed) + len(additions))
		if err := machine.chargeMemory(newLength * 32); err != nil {
			return nil, err
		}
		result := make([]any, 0, int(newLength))
		result = append(result, typed...)
		result = append(result, additions...)
		return result, nil
	case []string:
		newLength := int64(len(typed) + len(additions))
		if err := machine.chargeMemory(newLength * 32); err != nil {
			return nil, err
		}
		result := make([]any, 0, int(newLength))
		for _, item := range typed {
			result = append(result, item)
		}
		result = append(result, additions...)
		return result, nil
	case nil:
		if err := machine.chargeMemory(int64(len(additions)) * 32); err != nil {
			return nil, err
		}
		return append([]any(nil), additions...), nil
	default:
		return nil, fmt.Errorf("%w: cannot append to %T", ErrRuntime, base)
	}
}

func (machine *hookMachine) callSliceConversion(arrayType *ast.ArrayType, call *ast.CallExpr) (any, error) {
	if arrayType.Len != nil {
		return nil, fmt.Errorf("%w: array conversion is not supported", ErrRuntime)
	}
	if len(call.Args) != 1 {
		return nil, fmt.Errorf("%w: conversion needs one argument", ErrRuntime)
	}
	elementName := ""
	if identifier, ok := arrayType.Elt.(*ast.Ident); ok {
		elementName = identifier.Name
	}
	value, err := machine.evalExpression(call.Args[0])
	if err != nil {
		return nil, err
	}
	if elementName == "byte" {
		switch typed := value.(type) {
		case string:
			if err := machine.chargeMemory(int64(len(typed))); err != nil {
				return nil, err
			}
			return []byte(typed), nil
		case []byte:
			if err := machine.chargeMemory(int64(len(typed))); err != nil {
				return nil, err
			}
			return append([]byte(nil), typed...), nil
		}
	}
	if elementName == "rune" {
		if text, ok := value.(string); ok {
			runes := []rune(text)
			if err := machine.chargeMemory(int64(len(runes)) * 32); err != nil {
				return nil, err
			}
			result := make([]any, 0, len(runes))
			for _, runeValue := range runes {
				result = append(result, int64(runeValue))
			}
			return result, nil
		}
	}
	return nil, fmt.Errorf("%w: unsupported slice conversion", ErrRuntime)
}

func (machine *hookMachine) callPackageFunction(path, name string, arguments []ast.Expr) (any, error) {
	values, err := machine.evaluateArguments(arguments)
	if err != nil {
		return nil, err
	}
	switch path {
	case "strings":
		return machine.callStrings(name, values)
	case "bytes":
		return machine.callBytes(name, values)
	case "regexp":
		return machine.callRegexpPackage(name, values)
	case "encoding/json":
		return machine.callJSON(name, values)
	case "net/url":
		return machine.callURL(name, values)
	default:
		return nil, fmt.Errorf("%w: unsupported package %q", ErrRuntime, path)
	}
}

func (machine *hookMachine) evaluateArguments(arguments []ast.Expr) ([]any, error) {
	values := make([]any, 0, len(arguments))
	for _, argument := range arguments {
		value, err := machine.evalExpression(argument)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	return values, nil
}

func stringArg(arguments []any, index int) string {
	if index < 0 || index >= len(arguments) {
		return ""
	}
	return valueAsString(arguments[index])
}

func intArg(arguments []any, index int) int64 {
	if index < 0 || index >= len(arguments) {
		return 0
	}
	return valueAsInt(arguments[index])
}

func bytesArg(arguments []any, index int) []byte {
	if index < 0 || index >= len(arguments) {
		return nil
	}
	switch typed := arguments[index].(type) {
	case []byte:
		return typed
	case string:
		return []byte(typed)
	default:
		return []byte(valueAsString(arguments[index]))
	}
}

func (machine *hookMachine) callStrings(name string, arguments []any) (any, error) {
	switch name {
	case "Contains":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.Contains needs 2 arguments", ErrRuntime)
		}
		return strings.Contains(stringArg(arguments, 0), stringArg(arguments, 1)), nil
	case "ContainsAny":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.ContainsAny needs 2 arguments", ErrRuntime)
		}
		return strings.ContainsAny(stringArg(arguments, 0), stringArg(arguments, 1)), nil
	case "ContainsRune":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.ContainsRune needs 2 arguments", ErrRuntime)
		}
		return strings.ContainsRune(stringArg(arguments, 0), rune(intArg(arguments, 1))), nil
	case "HasPrefix":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.HasPrefix needs 2 arguments", ErrRuntime)
		}
		return strings.HasPrefix(stringArg(arguments, 0), stringArg(arguments, 1)), nil
	case "HasSuffix":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.HasSuffix needs 2 arguments", ErrRuntime)
		}
		return strings.HasSuffix(stringArg(arguments, 0), stringArg(arguments, 1)), nil
	case "EqualFold":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.EqualFold needs 2 arguments", ErrRuntime)
		}
		return strings.EqualFold(stringArg(arguments, 0), stringArg(arguments, 1)), nil
	case "Index":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.Index needs 2 arguments", ErrRuntime)
		}
		return int64(strings.Index(stringArg(arguments, 0), stringArg(arguments, 1))), nil
	case "LastIndex":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.LastIndex needs 2 arguments", ErrRuntime)
		}
		return int64(strings.LastIndex(stringArg(arguments, 0), stringArg(arguments, 1))), nil
	case "Count":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.Count needs 2 arguments", ErrRuntime)
		}
		return int64(strings.Count(stringArg(arguments, 0), stringArg(arguments, 1))), nil
	case "ReplaceAll":
		if len(arguments) != 3 {
			return nil, fmt.Errorf("%w: strings.ReplaceAll needs 3 arguments", ErrRuntime)
		}
		return machine.replaceString(stringArg(arguments, 0), stringArg(arguments, 1), stringArg(arguments, 2), -1)
	case "Replace":
		if len(arguments) != 4 {
			return nil, fmt.Errorf("%w: strings.Replace needs 4 arguments", ErrRuntime)
		}
		return machine.replaceString(stringArg(arguments, 0), stringArg(arguments, 1), stringArg(arguments, 2), int(intArg(arguments, 3)))
	case "Repeat":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.Repeat needs 2 arguments", ErrRuntime)
		}
		count := intArg(arguments, 1)
		if count < 0 {
			return nil, fmt.Errorf("%w: strings.Repeat negative count", ErrRuntime)
		}
		text := stringArg(arguments, 0)
		if count == 0 || len(text) == 0 {
			return "", nil
		}
		newLength, err := multiplyLength(int64(len(text)), count)
		if err != nil {
			return nil, err
		}
		if err := machine.chargeMemory(newLength); err != nil {
			return nil, err
		}
		if newLength > machine.limits.MaxStringBytes {
			return nil, fmt.Errorf("%w: string exceeds %d bytes", ErrStringLimit, machine.limits.MaxStringBytes)
		}
		return strings.Repeat(text, int(count)), nil
	case "Split":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.Split needs 2 arguments", ErrRuntime)
		}
		return machine.splitString(stringArg(arguments, 0), stringArg(arguments, 1), -1)
	case "SplitN":
		if len(arguments) != 3 {
			return nil, fmt.Errorf("%w: strings.SplitN needs 3 arguments", ErrRuntime)
		}
		return machine.splitString(stringArg(arguments, 0), stringArg(arguments, 1), int(intArg(arguments, 2)))
	case "Join":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.Join needs 2 arguments", ErrRuntime)
		}
		return machine.joinStrings(arguments[0], stringArg(arguments, 1))
	case "TrimSpace":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: strings.TrimSpace needs 1 argument", ErrRuntime)
		}
		return strings.TrimSpace(stringArg(arguments, 0)), nil
	case "Trim":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.Trim needs 2 arguments", ErrRuntime)
		}
		return strings.Trim(stringArg(arguments, 0), stringArg(arguments, 1)), nil
	case "TrimPrefix":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.TrimPrefix needs 2 arguments", ErrRuntime)
		}
		return strings.TrimPrefix(stringArg(arguments, 0), stringArg(arguments, 1)), nil
	case "TrimSuffix":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.TrimSuffix needs 2 arguments", ErrRuntime)
		}
		return strings.TrimSuffix(stringArg(arguments, 0), stringArg(arguments, 1)), nil
	case "TrimLeft":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.TrimLeft needs 2 arguments", ErrRuntime)
		}
		return strings.TrimLeft(stringArg(arguments, 0), stringArg(arguments, 1)), nil
	case "TrimRight":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.TrimRight needs 2 arguments", ErrRuntime)
		}
		return strings.TrimRight(stringArg(arguments, 0), stringArg(arguments, 1)), nil
	case "ToLower":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: strings.ToLower needs 1 argument", ErrRuntime)
		}
		text := stringArg(arguments, 0)
		if err := machine.chargeMemory(int64(len(text) * 2)); err != nil {
			return nil, err
		}
		return strings.ToLower(text), nil
	case "ToUpper":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: strings.ToUpper needs 1 argument", ErrRuntime)
		}
		text := stringArg(arguments, 0)
		if err := machine.chargeMemory(int64(len(text) * 2)); err != nil {
			return nil, err
		}
		return strings.ToUpper(text), nil
	case "Cut":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: strings.Cut needs 2 arguments", ErrRuntime)
		}
		before, after, found := strings.Cut(stringArg(arguments, 0), stringArg(arguments, 1))
		return tupleValue{before, after, found}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported strings.%s", ErrRuntime, name)
	}
}

func multiplyLength(length, count int64) (int64, error) {
	if length == 0 || count == 0 {
		return 0, nil
	}
	if count < 0 || length > math.MaxInt64/count {
		return 0, fmt.Errorf("%w: string expansion overflows", ErrMemoryLimit)
	}
	return length * count, nil
}

func (machine *hookMachine) replaceString(text, oldText, newText string, limit int) (any, error) {
	if limit == 0 {
		return text, nil
	}
	count := stringOccurrences(text, oldText, limit)
	newLength, err := expandedLength(int64(len(text)), int64(len(oldText)), int64(len(newText)), int64(count))
	if err != nil {
		return nil, err
	}
	if err := machine.chargeMemory(newLength); err != nil {
		return nil, err
	}
	if newLength > machine.limits.MaxStringBytes {
		return nil, fmt.Errorf("%w: string exceeds %d bytes", ErrStringLimit, machine.limits.MaxStringBytes)
	}
	if oldText == newText || count == 0 {
		return text, nil
	}
	if limit < 0 {
		return strings.ReplaceAll(text, oldText, newText), nil
	}
	return strings.Replace(text, oldText, newText, limit), nil
}

func stringOccurrences(text, oldText string, limit int) int {
	count := 0
	if oldText == "" {
		count = utf8.RuneCountInString(text) + 1
	} else {
		count = strings.Count(text, oldText)
	}
	if limit >= 0 && count > limit {
		count = limit
	}
	return count
}

func expandedLength(baseLength, oldLength, newLength, count int64) (int64, error) {
	delta := newLength - oldLength
	if delta > 0 && count > (math.MaxInt64-baseLength)/delta {
		return 0, fmt.Errorf("%w: string expansion overflows", ErrMemoryLimit)
	}
	if delta < 0 && count > baseLength/(-delta) {
		return 0, fmt.Errorf("%w: invalid string expansion", ErrMemoryLimit)
	}
	result := baseLength + delta*count
	if result < 0 {
		return 0, fmt.Errorf("%w: invalid string expansion", ErrMemoryLimit)
	}
	return result, nil
}

func (machine *hookMachine) splitString(text, separator string, n int) (any, error) {
	pieces := 1
	if separator == "" {
		pieces = utf8.RuneCountInString(text) + 1
	} else {
		pieces = strings.Count(text, separator) + 1
	}
	if n == 0 {
		pieces = 0
	} else if n > 0 && pieces > n {
		pieces = n
	}
	if err := machine.chargeMemory(int64(pieces) * 32); err != nil {
		return nil, err
	}
	var parts []string
	if n < 0 {
		parts = strings.Split(text, separator)
	} else {
		parts = strings.SplitN(text, separator, n)
	}
	result := make([]any, 0, len(parts))
	for _, part := range parts {
		result = append(result, part)
	}
	return result, nil
}

func (machine *hookMachine) joinStrings(elements any, separator string) (any, error) {
	values := []string{}
	switch typed := elements.(type) {
	case []any:
		for _, element := range typed {
			values = append(values, valueAsString(element))
		}
	case []string:
		values = typed
	default:
		return nil, fmt.Errorf("%w: strings.Join needs a string slice", ErrRuntime)
	}
	total := int64(0)
	for index, value := range values {
		total += int64(len(value))
		if index > 0 {
			total += int64(len(separator))
		}
	}
	if err := machine.chargeMemory(total); err != nil {
		return nil, err
	}
	if total > machine.limits.MaxStringBytes {
		return nil, fmt.Errorf("%w: string exceeds %d bytes", ErrStringLimit, machine.limits.MaxStringBytes)
	}
	var builder strings.Builder
	builder.Grow(int(total))
	for index, value := range values {
		if index > 0 {
			builder.WriteString(separator)
		}
		builder.WriteString(value)
	}
	return builder.String(), nil
}

func (machine *hookMachine) callBytes(name string, arguments []any) (any, error) {
	switch name {
	case "Contains":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: bytes.Contains needs 2 arguments", ErrRuntime)
		}
		return bytes.Contains(bytesArg(arguments, 0), bytesArg(arguments, 1)), nil
	case "Equal":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: bytes.Equal needs 2 arguments", ErrRuntime)
		}
		return bytes.Equal(bytesArg(arguments, 0), bytesArg(arguments, 1)), nil
	case "HasPrefix":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: bytes.HasPrefix needs 2 arguments", ErrRuntime)
		}
		return bytes.HasPrefix(bytesArg(arguments, 0), bytesArg(arguments, 1)), nil
	case "HasSuffix":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: bytes.HasSuffix needs 2 arguments", ErrRuntime)
		}
		return bytes.HasSuffix(bytesArg(arguments, 0), bytesArg(arguments, 1)), nil
	case "Index":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: bytes.Index needs 2 arguments", ErrRuntime)
		}
		return int64(bytes.Index(bytesArg(arguments, 0), bytesArg(arguments, 1))), nil
	case "Count":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: bytes.Count needs 2 arguments", ErrRuntime)
		}
		return int64(bytes.Count(bytesArg(arguments, 0), bytesArg(arguments, 1))), nil
	case "ReplaceAll":
		if len(arguments) != 3 {
			return nil, fmt.Errorf("%w: bytes.ReplaceAll needs 3 arguments", ErrRuntime)
		}
		return machine.replaceBytes(bytesArg(arguments, 0), bytesArg(arguments, 1), bytesArg(arguments, 2), -1)
	case "Replace":
		if len(arguments) != 4 {
			return nil, fmt.Errorf("%w: bytes.Replace needs 4 arguments", ErrRuntime)
		}
		return machine.replaceBytes(bytesArg(arguments, 0), bytesArg(arguments, 1), bytesArg(arguments, 2), int(intArg(arguments, 3)))
	case "ToLower":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: bytes.ToLower needs 1 argument", ErrRuntime)
		}
		source := bytesArg(arguments, 0)
		if err := machine.chargeMemory(int64(len(source) * 2)); err != nil {
			return nil, err
		}
		return bytes.ToLower(source), nil
	case "ToUpper":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: bytes.ToUpper needs 1 argument", ErrRuntime)
		}
		source := bytesArg(arguments, 0)
		if err := machine.chargeMemory(int64(len(source) * 2)); err != nil {
			return nil, err
		}
		return bytes.ToUpper(source), nil
	case "TrimSpace":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: bytes.TrimSpace needs 1 argument", ErrRuntime)
		}
		return bytes.TrimSpace(bytesArg(arguments, 0)), nil
	case "TrimPrefix":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: bytes.TrimPrefix needs 2 arguments", ErrRuntime)
		}
		return bytes.TrimPrefix(bytesArg(arguments, 0), bytesArg(arguments, 1)), nil
	case "TrimSuffix":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: bytes.TrimSuffix needs 2 arguments", ErrRuntime)
		}
		return bytes.TrimSuffix(bytesArg(arguments, 0), bytesArg(arguments, 1)), nil
	case "Split":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: bytes.Split needs 2 arguments", ErrRuntime)
		}
		return machine.splitBytes(bytesArg(arguments, 0), bytesArg(arguments, 1)), nil
	case "Join":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: bytes.Join needs 2 arguments", ErrRuntime)
		}
		return machine.joinBytes(arguments[0], bytesArg(arguments, 1))
	default:
		return nil, fmt.Errorf("%w: unsupported bytes.%s", ErrRuntime, name)
	}
}

func (machine *hookMachine) replaceBytes(source, oldValue, newValue []byte, limit int) (any, error) {
	if limit == 0 {
		return source, nil
	}
	count := bytes.Count(source, oldValue)
	if len(oldValue) == 0 {
		count = utf8.RuneCount(source) + 1
	}
	if limit >= 0 && count > limit {
		count = limit
	}
	newLength, err := expandedLength(int64(len(source)), int64(len(oldValue)), int64(len(newValue)), int64(count))
	if err != nil {
		return nil, err
	}
	if err := machine.chargeMemory(newLength); err != nil {
		return nil, err
	}
	if newLength > machine.limits.MaxStringBytes {
		return nil, fmt.Errorf("%w: bytes exceed %d bytes", ErrStringLimit, machine.limits.MaxStringBytes)
	}
	if bytes.Equal(oldValue, newValue) || count == 0 {
		return source, nil
	}
	if limit < 0 {
		return bytes.ReplaceAll(source, oldValue, newValue), nil
	}
	return bytes.Replace(source, oldValue, newValue, limit), nil
}

func (machine *hookMachine) splitBytes(source, separator []byte) []any {
	parts := bytes.Split(source, separator)
	result := make([]any, 0, len(parts))
	for _, part := range parts {
		result = append(result, part)
	}
	return result
}

func (machine *hookMachine) joinBytes(elements any, separator []byte) (any, error) {
	parts := [][]byte{}
	switch typed := elements.(type) {
	case []any:
		for _, element := range typed {
			switch value := element.(type) {
			case []byte:
				parts = append(parts, value)
			case string:
				parts = append(parts, []byte(value))
			default:
				parts = append(parts, []byte(valueAsString(value)))
			}
		}
	default:
		return nil, fmt.Errorf("%w: bytes.Join needs a byte slice slice", ErrRuntime)
	}
	total := int64(0)
	for index, part := range parts {
		total += int64(len(part))
		if index > 0 {
			total += int64(len(separator))
		}
	}
	if err := machine.chargeMemory(total); err != nil {
		return nil, err
	}
	if total > machine.limits.MaxStringBytes {
		return nil, fmt.Errorf("%w: bytes exceed %d bytes", ErrStringLimit, machine.limits.MaxStringBytes)
	}
	return bytes.Join(parts, separator), nil
}

func (machine *hookMachine) callRegexpPackage(name string, arguments []any) (any, error) {
	switch name {
	case "Compile":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: regexp.Compile needs 1 argument", ErrRuntime)
		}
		pattern := stringArg(arguments, 0)
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return tupleValue{nil, runtimeErrorValue{message: err.Error()}}, nil
		}
		if err := machine.chargeMemory(int64(len(pattern)) * 4); err != nil {
			return nil, err
		}
		return tupleValue{&regexpValue{pattern: pattern, compiled: compiled}, nil}, nil
	case "MustCompile":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: regexp.MustCompile needs 1 argument", ErrRuntime)
		}
		pattern := stringArg(arguments, 0)
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("%w: regexp: %v", ErrRuntime, err)
		}
		if err := machine.chargeMemory(int64(len(pattern)) * 4); err != nil {
			return nil, err
		}
		return &regexpValue{pattern: pattern, compiled: compiled}, nil
	case "MatchString":
		if len(arguments) != 2 {
			return nil, fmt.Errorf("%w: regexp.MatchString needs 2 arguments", ErrRuntime)
		}
		compiled, err := regexp.Compile(stringArg(arguments, 0))
		if err != nil {
			return false, nil
		}
		return compiled.MatchString(stringArg(arguments, 1)), nil
	case "QuoteMeta":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: regexp.QuoteMeta needs 1 argument", ErrRuntime)
		}
		result := regexp.QuoteMeta(stringArg(arguments, 0))
		if err := machine.chargeStringSize(int64(len(result))); err != nil {
			return nil, err
		}
		return result, nil
	default:
		return nil, fmt.Errorf("%w: unsupported regexp.%s", ErrRuntime, name)
	}
}

func (machine *hookMachine) callJSON(name string, arguments []any) (any, error) {
	switch name {
	case "Marshal":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: json.Marshal needs 1 argument", ErrRuntime)
		}
		encoded, err := json.Marshal(arguments[0])
		if err != nil {
			return tupleValue{nil, runtimeErrorValue{message: err.Error()}}, nil
		}
		if err := machine.chargeStringSize(int64(len(encoded))); err != nil {
			return nil, err
		}
		return tupleValue{encoded, nil}, nil
	case "Valid":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: json.Valid needs 1 argument", ErrRuntime)
		}
		switch value := arguments[0].(type) {
		case []byte:
			return json.Valid(value), nil
		case string:
			return json.Valid([]byte(value)), nil
		default:
			return false, nil
		}
	case "Unmarshal", "Indent":
		return nil, fmt.Errorf("%w: json.%s requires an unsupported pointer argument", ErrRuntime, name)
	default:
		return nil, fmt.Errorf("%w: unsupported json.%s", ErrRuntime, name)
	}
}

func (machine *hookMachine) callURL(name string, arguments []any) (any, error) {
	switch name {
	case "QueryEscape", "PathEscape":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: url.%s needs 1 argument", ErrRuntime, name)
		}
		text := stringArg(arguments, 0)
		if err := machine.chargeMemory(int64(len(text)*3 + 16)); err != nil {
			return nil, err
		}
		var result string
		if name == "QueryEscape" {
			result = url.QueryEscape(text)
		} else {
			result = url.PathEscape(text)
		}
		if err := machine.chargeStringSize(int64(len(result))); err != nil {
			return nil, err
		}
		return result, nil
	case "QueryUnescape", "PathUnescape":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: url.%s needs 1 argument", ErrRuntime, name)
		}
		text := stringArg(arguments, 0)
		if err := machine.chargeMemory(int64(len(text))); err != nil {
			return nil, err
		}
		var result string
		var err error
		if name == "QueryUnescape" {
			result, err = url.QueryUnescape(text)
		} else {
			result, err = url.PathUnescape(text)
		}
		if err != nil {
			return tupleValue{"", runtimeErrorValue{message: err.Error()}}, nil
		}
		return tupleValue{result, nil}, nil
	case "ParseQuery":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: url.ParseQuery needs 1 argument", ErrRuntime)
		}
		query := stringArg(arguments, 0)
		if err := machine.chargeMemory(int64(len(query)*2 + 64)); err != nil {
			return nil, err
		}
		values, err := url.ParseQuery(query)
		if err != nil {
			return tupleValue{nil, runtimeErrorValue{message: err.Error()}}, nil
		}
		result := map[string]any{}
		for key, list := range values {
			items := make([]any, 0, len(list))
			for _, item := range list {
				items = append(items, item)
			}
			result[key] = items
		}
		return tupleValue{result, nil}, nil
	case "Parse":
		if len(arguments) != 1 {
			return nil, fmt.Errorf("%w: url.Parse needs 1 argument", ErrRuntime)
		}
		rawURL := stringArg(arguments, 0)
		if err := machine.chargeMemory(int64(len(rawURL)*2 + 64)); err != nil {
			return nil, err
		}
		parsed, err := url.Parse(rawURL)
		if err != nil {
			return tupleValue{nil, runtimeErrorValue{message: err.Error()}}, nil
		}
		result := map[string]any{
			"Scheme":   parsed.Scheme,
			"Host":     parsed.Host,
			"Hostname": parsed.Hostname(),
			"Path":     parsed.Path,
			"RawQuery": parsed.RawQuery,
			"Fragment": parsed.Fragment,
			"String":   parsed.String(),
		}
		return tupleValue{result, nil}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported url.%s", ErrRuntime, name)
	}
}

func (machine *hookMachine) callBase64(encoding encodingValue, method string, argumentExpressions []ast.Expr) (any, error) {
	values, err := machine.evaluateArguments(argumentExpressions)
	if err != nil {
		return nil, err
	}
	switch method {
	case "EncodeToString":
		if len(values) != 1 {
			return nil, fmt.Errorf("%w: EncodeToString needs 1 argument", ErrRuntime)
		}
		input := bytesArg(values, 0)
		encodedLength := encoding.encoding.EncodedLen(len(input))
		if err := machine.chargeMemory(int64(encodedLength)); err != nil {
			return nil, err
		}
		if int64(encodedLength) > machine.limits.MaxStringBytes {
			return nil, fmt.Errorf("%w: encoded string exceeds %d bytes", ErrStringLimit, machine.limits.MaxStringBytes)
		}
		return encoding.encoding.EncodeToString(input), nil
	case "DecodeString":
		if len(values) != 1 {
			return nil, fmt.Errorf("%w: DecodeString needs 1 argument", ErrRuntime)
		}
		text := stringArg(values, 0)
		decodedLength := encoding.encoding.DecodedLen(len(text))
		if err := machine.chargeMemory(int64(decodedLength)); err != nil {
			return nil, err
		}
		decoded, decodeErr := encoding.encoding.DecodeString(text)
		if decodeErr != nil {
			return tupleValue{[]byte(nil), runtimeErrorValue{message: decodeErr.Error()}}, nil
		}
		return tupleValue{decoded, nil}, nil
	default:
		return nil, fmt.Errorf("%w: unsupported base64 method %s", ErrRuntime, method)
	}
}

func (machine *hookMachine) callMethod(receiver any, method string, argumentExpressions []ast.Expr) (any, error) {
	values, err := machine.evaluateArguments(argumentExpressions)
	if err != nil {
		return nil, err
	}
	switch typed := receiver.(type) {
	case *regexpValue:
		return machine.callRegexpMethod(typed, method, values)
	case encodingValue:
		switch method {
		case "EncodeToString":
			input := bytesArg(values, 0)
			encodedLength := typed.encoding.EncodedLen(len(input))
			if err := machine.chargeMemory(int64(encodedLength)); err != nil {
				return nil, err
			}
			if int64(encodedLength) > machine.limits.MaxStringBytes {
				return nil, fmt.Errorf("%w: encoded string exceeds %d bytes", ErrStringLimit, machine.limits.MaxStringBytes)
			}
			return typed.encoding.EncodeToString(input), nil
		case "DecodeString":
			text := stringArg(values, 0)
			decodedLength := typed.encoding.DecodedLen(len(text))
			if err := machine.chargeMemory(int64(decodedLength)); err != nil {
				return nil, err
			}
			decoded, decodeErr := typed.encoding.DecodeString(text)
			if decodeErr != nil {
				return tupleValue{[]byte(nil), runtimeErrorValue{message: decodeErr.Error()}}, nil
			}
			return tupleValue{decoded, nil}, nil
		}
	case map[string]any:
		switch method {
		case "Get":
			return typed[valueAsString(firstArgument(values))], nil
		case "Set", "Add":
			if len(values) >= 2 {
				key := valueAsString(values[0])
				if _, exists := typed[key]; !exists {
					if err := machine.chargeMemory(64); err != nil {
						return nil, err
					}
				}
				typed[key] = values[1]
			}
			return nil, nil
		case "Del":
			delete(typed, valueAsString(firstArgument(values)))
			return nil, nil
		case "String":
			encoded, marshalErr := json.Marshal(typed)
			if marshalErr == nil {
				return string(encoded), nil
			}
		}
	}
	return nil, fmt.Errorf("%w: unsupported method %q on %T", ErrRuntime, method, receiver)
}

func firstArgument(values []any) any {
	if len(values) == 0 {
		return nil
	}
	return values[0]
}

func (machine *hookMachine) callRegexpMethod(instance *regexpValue, method string, values []any) (any, error) {
	if instance == nil || instance.compiled == nil {
		return nil, fmt.Errorf("%w: nil regexp", ErrRuntime)
	}
	switch method {
	case "MatchString":
		if len(values) != 1 {
			return nil, fmt.Errorf("%w: MatchString needs 1 argument", ErrRuntime)
		}
		return instance.compiled.MatchString(stringArg(values, 0)), nil
	case "ReplaceAllString", "ReplaceAllLiteralString":
		if len(values) != 2 {
			return nil, fmt.Errorf("%w: %s needs 2 arguments", ErrRuntime, method)
		}
		text := stringArg(values, 0)
		replacement := stringArg(values, 1)
		estimate := regexpReplacementEstimate(text, replacement, method == "ReplaceAllString")
		if err := machine.chargeMemory(estimate); err != nil {
			return nil, err
		}
		if estimate > machine.limits.MaxStringBytes {
			return nil, fmt.Errorf("%w: regexp result could exceed %d bytes", ErrStringLimit, machine.limits.MaxStringBytes)
		}
		var result string
		if method == "ReplaceAllString" {
			result = instance.compiled.ReplaceAllString(text, replacement)
		} else {
			result = instance.compiled.ReplaceAllLiteralString(text, replacement)
		}
		if int64(len(result)) > machine.limits.MaxStringBytes {
			return nil, fmt.Errorf("%w: regexp result exceeds %d bytes", ErrStringLimit, machine.limits.MaxStringBytes)
		}
		return result, nil
	case "FindString":
		if len(values) != 1 {
			return nil, fmt.Errorf("%w: FindString needs 1 argument", ErrRuntime)
		}
		return instance.compiled.FindString(stringArg(values, 0)), nil
	case "FindStringSubmatch":
		if len(values) != 1 {
			return nil, fmt.Errorf("%w: FindStringSubmatch needs 1 argument", ErrRuntime)
		}
		matches := instance.compiled.FindStringSubmatch(stringArg(values, 0))
		if matches == nil {
			return nil, nil
		}
		result := make([]any, 0, len(matches))
		for _, match := range matches {
			result = append(result, match)
		}
		return result, nil
	case "FindAllString":
		if len(values) != 2 {
			return nil, fmt.Errorf("%w: FindAllString needs 2 arguments", ErrRuntime)
		}
		matches := instance.compiled.FindAllString(stringArg(values, 0), int(intArg(values, 1)))
		if err := machine.chargeMemory(int64(len(matches)) * 32); err != nil {
			return nil, err
		}
		result := make([]any, 0, len(matches))
		for _, match := range matches {
			result = append(result, match)
		}
		return result, nil
	case "Split":
		if len(values) != 2 {
			return nil, fmt.Errorf("%w: Split needs 2 arguments", ErrRuntime)
		}
		matches := instance.compiled.Split(stringArg(values, 0), int(intArg(values, 1)))
		if err := machine.chargeMemory(int64(len(matches)) * 32); err != nil {
			return nil, err
		}
		result := make([]any, 0, len(matches))
		for _, match := range matches {
			result = append(result, match)
		}
		return result, nil
	case "String":
		return instance.pattern, nil
	default:
		return nil, fmt.Errorf("%w: unsupported regexp method %s", ErrRuntime, method)
	}
}

func regexpReplacementEstimate(text, replacement string, expand bool) int64 {
	inputLength := int64(len(text)) + 1
	if expand && strings.Contains(replacement, "$") {
		perMatch := int64(len(replacement))*inputLength + inputLength
		if inputLength > math.MaxInt64/perMatch {
			return math.MaxInt64
		}
		return inputLength * perMatch
	}
	perMatch := int64(len(replacement)) + 1
	if inputLength > math.MaxInt64/perMatch {
		return math.MaxInt64
	}
	return int64(len(text)) + inputLength*perMatch
}
