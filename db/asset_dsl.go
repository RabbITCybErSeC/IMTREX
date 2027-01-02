package db

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"ganigeorgiev.com/pocketbase/dbx"
)

type Expr struct {
	Field string
	Op    string
	Value string
}

type astNode struct {
	kind     string
	children []*astNode
	expr     *Expr
}

func andNode(children []*astNode) *astNode {
	return &astNode{kind: "and", children: children}
}

func orNode(children []*astNode) *astNode {
	return &astNode{kind: "or", children: children}
}

func leafNode(expr Expr) *astNode {
	return &astNode{kind: "leaf", expr: &expr}
}

var knownStringFields = map[string]string{
	"domain":       "domain",
	"root_domain":  "root_domain",
	"ip":           "ip",
	"url":          "url",
	"page_title":   "page_title",
	"title":        "page_title",
	"icp":          "icp",
	"service_name": "service_name",
	"app_name":     "app_name",
	"bundle_id":    "bundle_id",
	"category":     "category",
	"app_icp":      "app_icp",
	"method":       "method",
	"service_type": "service_type",
	"record_type":  "record_type",
}

var knownArrayFields = map[string]string{
	"technology":   "technologies",
	"technologies": "technologies",
	"tech":         "technologies",
}

var knownNumericFields = map[string]string{
	"port":        "port",
	"status_code": "status_code",
	"status":      "status_code",
}

var fullTextCols = []string{
	"domain", "root_domain", "ip", "url", "page_title",
	"icp", "service_name", "app_name", "app_description",
}

func isKnownField(field string) bool {
	field = strings.ToLower(field)
	_, isString := knownStringFields[field]
	_, isArray := knownArrayFields[field]
	_, isNumeric := knownNumericFields[field]
	return isString || isArray || isNumeric || field == "company_id" || field == "task_id"
}

const (
	tkField = "FIELD"
	tkBare  = "BARE"
	tkAnd   = "AND"
	tkOr    = "OR"
	tkLP    = "LPAREN"
	tkRP    = "RPAREN"
	tkEOF   = "EOF"
)

const (
	maxDSLLength = 4 << 10
	maxDSLDepth  = 32
)

type tok struct {
	kind string
	expr *Expr
}

func tokenize(input string) ([]tok, error) {
	var tokens []tok
	position := 0
	for position < len(input) {
		for position < len(input) && unicode.IsSpace(rune(input[position])) {
			position++
		}
		if position >= len(input) {
			break
		}
		switch input[position] {
		case '(':
			tokens = append(tokens, tok{kind: tkLP})
			position++
		case ')':
			tokens = append(tokens, tok{kind: tkRP})
			position++
		default:
			if expr, end, ok := tryParseFieldExpr(input, position); ok {
				tokens = append(tokens, tok{kind: tkField, expr: &expr})
				position = end
				continue
			}
			word, end := readToken(input, position)
			if word == "" {
				position++
				continue
			}
			switch strings.ToUpper(word) {
			case "AND":
				tokens = append(tokens, tok{kind: tkAnd})
			case "OR":
				tokens = append(tokens, tok{kind: tkOr})
			default:
				expr := Expr{Field: "", Op: "=", Value: word}
				tokens = append(tokens, tok{kind: tkBare, expr: &expr})
			}
			position = end
		}
	}
	tokens = append(tokens, tok{kind: tkEOF})
	return tokens, nil
}

type dslParser struct {
	tokens []tok
	pos    int
	depth  int
}

func (parser *dslParser) peek() tok {
	if parser.pos >= len(parser.tokens) {
		return tok{kind: tkEOF}
	}
	return parser.tokens[parser.pos]
}

func (parser *dslParser) consume() tok {
	token := parser.peek()
	parser.pos++
	return token
}

func (parser *dslParser) parseOr() (*astNode, error) {
	left, err := parser.parseAnd()
	if err != nil {
		return nil, err
	}
	children := []*astNode{left}
	for parser.peek().kind == tkOr {
		parser.consume()
		right, err := parser.parseAnd()
		if err != nil {
			return nil, err
		}
		children = append(children, right)
	}
	if len(children) == 1 {
		return children[0], nil
	}
	return orNode(children), nil
}

func (parser *dslParser) parseAnd() (*astNode, error) {
	left, err := parser.parseAtom()
	if err != nil {
		return nil, err
	}
	children := []*astNode{left}
	for parser.peek().kind == tkAnd {
		parser.consume()
		right, err := parser.parseAtom()
		if err != nil {
			return nil, err
		}
		children = append(children, right)
	}
	if len(children) == 1 {
		return children[0], nil
	}
	return andNode(children), nil
}

func (parser *dslParser) parseAtom() (*astNode, error) {
	token := parser.peek()
	switch token.kind {
	case tkField, tkBare:
		parser.consume()
		return leafNode(*token.expr), nil
	case tkLP:
		parser.consume()
		if parser.depth >= maxDSLDepth {
			return nil, fmt.Errorf("DSL query nesting is too deep (maximum %d levels)", maxDSLDepth)
		}
		parser.depth++
		node, err := parser.parseOr()
		if err != nil {
			return nil, err
		}
		if parser.peek().kind != tkRP {
			return nil, fmt.Errorf("DSL syntax error: missing closing parenthesis ')'")
		}
		parser.consume()
		parser.depth--
		return node, nil
	case tkEOF:
		return nil, fmt.Errorf("DSL syntax error: incomplete expression")
	default:
		return nil, fmt.Errorf("DSL syntax error: unexpected token '%s'", token.kind)
	}
}

func ParseDSL(dsl string) (*astNode, error) {
	if strings.TrimSpace(dsl) == "" {
		return nil, nil
	}
	if len(dsl) > maxDSLLength {
		return nil, fmt.Errorf("DSL query is too long (maximum %d bytes)", maxDSLLength)
	}
	tokens, err := tokenize(dsl)
	if err != nil {
		return nil, err
	}
	parser := &dslParser{tokens: tokens}
	node, err := parser.parseOr()
	if err != nil {
		return nil, err
	}
	if parser.peek().kind != tkEOF {
		return nil, fmt.Errorf("DSL syntax error: unexpected content '%s'", parser.peek().kind)
	}
	return node, nil
}

type whereBuilder struct {
	params dbx.Params
	next   int
}

func newWhereBuilder() *whereBuilder {
	return &whereBuilder{params: dbx.Params{}}
}

func (builder *whereBuilder) bind(value any) string {
	builder.next++
	name := "dsl" + strconv.Itoa(builder.next)
	builder.params[name] = value
	return "{:" + name + "}"
}

func (builder *whereBuilder) build(node *astNode) (string, error) {
	switch node.kind {
	case "and":
		parts := make([]string, 0, len(node.children))
		for _, child := range node.children {
			clause, err := builder.build(child)
			if err != nil {
				return "", err
			}
			parts = append(parts, "("+clause+")")
		}
		return strings.Join(parts, " AND "), nil
	case "or":
		parts := make([]string, 0, len(node.children))
		for _, child := range node.children {
			clause, err := builder.build(child)
			if err != nil {
				return "", err
			}
			parts = append(parts, "("+clause+")")
		}
		return strings.Join(parts, " OR "), nil
	case "leaf":
		return builder.buildLeaf(*node.expr)
	}
	return "", fmt.Errorf("unknown node kind: %s", node.kind)
}

func escapeLikePattern(value string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(value)
}

func (builder *whereBuilder) buildLeaf(expr Expr) (string, error) {
	field := strings.ToLower(expr.Field)
	if field == "" {
		placeholder := builder.bind("%" + escapeLikePattern(expr.Value) + "%")
		parts := make([]string, 0, len(fullTextCols)+2)
		for _, column := range fullTextCols {
			parts = append(parts, "LOWER("+column+`) LIKE LOWER(`+placeholder+`) ESCAPE '\'`)
		}
		parts = append(parts,
			`EXISTS (SELECT 1 FROM json_each(technologies) AS entry WHERE LOWER(entry.value) LIKE LOWER(`+placeholder+`) ESCAPE '\')`,
			`EXISTS (SELECT 1 FROM json_each(bound_domains) AS entry WHERE LOWER(entry.value) LIKE LOWER(`+placeholder+`) ESCAPE '\')`,
		)
		return "(" + strings.Join(parts, " OR ") + ")", nil
	}
	if field == "task_id" {
		return `EXISTS (SELECT 1 FROM json_each(task_ids) WHERE json_each.value = ` + builder.bind(expr.Value) + `)`, nil
	}
	if field == "company_id" {
		return "company_id = " + builder.bind(expr.Value), nil
	}
	if column, ok := knownNumericFields[field]; ok {
		number, err := strconv.Atoi(expr.Value)
		if err != nil {
			return "", fmt.Errorf("the field %s requires an integer value: %s", field, expr.Value)
		}
		operator := expr.Op
		if operator == "==" {
			operator = "="
		}
		if operator != "=" && operator != "!=" && operator != ">" && operator != ">=" && operator != "<" && operator != "<=" {
			return "", fmt.Errorf("the field %s does not support the operator %s", field, expr.Op)
		}
		return fmt.Sprintf("%s %s %s", column, operator, builder.bind(number)), nil
	}
	if column, ok := knownArrayFields[field]; ok {
		switch expr.Op {
		case "==":
			return `EXISTS (SELECT 1 FROM json_each(` + column + `) WHERE json_each.value = ` + builder.bind(expr.Value) + `)`, nil
		case "!=":
			return `NOT EXISTS (SELECT 1 FROM json_each(` + column + `) WHERE json_each.value = ` + builder.bind(expr.Value) + `)`, nil
		case "=":
			placeholder := builder.bind("%" + escapeLikePattern(expr.Value) + "%")
			return `EXISTS (SELECT 1 FROM json_each(` + column + `) AS entry WHERE LOWER(entry.value) LIKE LOWER(` + placeholder + `) ESCAPE '\')`, nil
		default:
			return "", fmt.Errorf("the array field %s does not support the operator %s", field, expr.Op)
		}
	}
	if column, ok := knownStringFields[field]; ok {
		switch expr.Op {
		case "=":
			placeholder := builder.bind("%" + escapeLikePattern(expr.Value) + "%")
			return "LOWER(" + column + `) LIKE LOWER(` + placeholder + `) ESCAPE '\'`, nil
		case "==":
			return column + " = " + builder.bind(expr.Value), nil
		case "!=":
			placeholder := builder.bind("%" + escapeLikePattern(expr.Value) + "%")
			return "LOWER(" + column + `) NOT LIKE LOWER(` + placeholder + `) ESCAPE '\'`, nil
		default:
			return "", fmt.Errorf("the string field %s does not support the operator %s", field, expr.Op)
		}
	}
	return "", fmt.Errorf("unknown field: %s", field)
}

func buildDSLWhere(node *astNode) (string, dbx.Params, error) {
	if node == nil {
		return "1=1", dbx.Params{}, nil
	}
	builder := newWhereBuilder()
	clause, err := builder.build(node)
	if err != nil {
		return "", nil, err
	}
	return clause, builder.params, nil
}

func tryParseFieldExpr(input string, position int) (Expr, int, bool) {
	index := position
	if index >= len(input) || !isIdentStart(input[index]) {
		return Expr{}, position, false
	}
	for index < len(input) && isIdentChar(input[index]) {
		index++
	}
	field := strings.ToLower(input[position:index])
	if !isKnownField(field) {
		return Expr{}, position, false
	}
	if index >= len(input) {
		return Expr{}, position, false
	}
	var operator string
	switch {
	case index+1 < len(input) && (input[index] == '=' || input[index] == '!' || input[index] == '>' || input[index] == '<') && input[index+1] == '=':
		operator = input[index : index+2]
		index += 2
	case input[index] == '>' || input[index] == '<' || input[index] == '=':
		operator = string(input[index])
		index++
	default:
		return Expr{}, position, false
	}
	value, end := readToken(input, index)
	if end == index {
		return Expr{}, position, false
	}
	return Expr{Field: field, Op: operator, Value: value}, end, true
}

func readToken(input string, position int) (string, int) {
	if position >= len(input) {
		return "", position
	}
	if input[position] == '"' {
		index := position + 1
		for index < len(input) && input[index] != '"' {
			index++
		}
		value := input[position+1 : index]
		if index < len(input) {
			index++
		}
		return value, index
	}
	index := position
	for index < len(input) && !unicode.IsSpace(rune(input[index])) && input[index] != '(' && input[index] != ')' {
		index++
	}
	return input[position:index], index
}

func isIdentStart(character byte) bool {
	return character == '_' || (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z')
}

func isIdentChar(character byte) bool {
	return isIdentStart(character) || (character >= '0' && character <= '9')
}

func ValidateDSL(dsl string) error {
	node, err := ParseDSL(dsl)
	if err != nil {
		return err
	}
	_, _, err = buildDSLWhere(node)
	return err
}

func (assets *AssetStore) CountDSL(dsl, typ, taskID string) (int, error) {
	node, err := ParseDSL(dsl)
	if err != nil {
		return 0, err
	}
	where, params, err := buildDSLWhere(node)
	if err != nil {
		return 0, err
	}
	if typ != "" {
		params["type"] = typ
		where += " AND type = {:type}"
	}
	if taskID != "" {
		params["task"] = taskID
		where += " AND EXISTS (SELECT 1 FROM json_each(task_ids) WHERE json_each.value = {:task})"
	}
	var count int
	err = assets.builder().NewQuery("SELECT COUNT(*) FROM assets WHERE " + where).Bind(params).Row(&count)
	return count, err
}

func (assets *AssetStore) QueryDSL(dsl, typ, taskID string, limit, offset int) ([]*Asset, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	node, err := ParseDSL(dsl)
	if err != nil {
		return nil, err
	}
	where, params, err := buildDSLWhere(node)
	if err != nil {
		return nil, err
	}
	if typ != "" {
		params["type"] = typ
		where += " AND a.type = {:type}"
	}
	if taskID != "" {
		params["task"] = taskID
		where += " AND EXISTS (SELECT 1 FROM json_each(a.task_ids) WHERE json_each.value = {:task})"
	}
	params["limit"] = limit
	params["offset"] = offset
	query := assets.builder().NewQuery(
		`SELECT ` + assetSelectColumns + ` FROM assets a WHERE ` + where +
			` ORDER BY a.last_seen DESC, a.id DESC LIMIT {:limit} OFFSET {:offset}`,
	).Bind(params)
	found, err := queryAssets(query)
	if err != nil {
		return nil, err
	}
	if taskID != "" {
		if err := assets.hydrateTaskAssetSources(taskID, found); err != nil {
			return nil, err
		}
	}
	return found, nil
}

func (assets *AssetStore) QueryDSLInScope(dsl, typ, taskID string, limit, offset int) ([]*Asset, error) {
	if taskID == "" {
		return assets.QueryDSL(dsl, typ, "", limit, offset)
	}
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	node, err := ParseDSL(dsl)
	if err != nil {
		return nil, err
	}
	where, params, err := buildDSLWhere(node)
	if err != nil {
		return nil, err
	}
	params["task"] = taskID
	if typ != "" {
		params["type"] = typ
		where += " AND a.type = {:type}"
	}
	where += " AND a.id IN (SELECT id FROM target)"
	params["limit"] = limit
	params["offset"] = offset
	query := assets.builder().NewQuery(
		`WITH ` + scopeTargetCTE + ` SELECT ` + assetSelectColumns + ` FROM assets a WHERE ` + where +
			` ORDER BY a.last_seen DESC, a.id DESC LIMIT {:limit} OFFSET {:offset}`,
	).Bind(params)
	found, err := queryAssets(query)
	if err != nil {
		return nil, err
	}
	if err := assets.hydrateTaskAssetSources(taskID, found); err != nil {
		return nil, err
	}
	return found, nil
}

func (assets *AssetStore) GetByIDsInScope(taskID string, ids []string) ([]*Asset, error) {
	if taskID == "" {
		return assets.GetByIDs(ids)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	encodedIDs, err := encodeJSON(ids)
	if err != nil {
		return nil, err
	}
	query := assets.builder().NewQuery(
		`WITH ` + scopeTargetCTE + ` SELECT ` + assetSelectColumns + ` FROM assets a WHERE a.id IN (SELECT value FROM json_each({:ids})) AND a.id IN (SELECT id FROM target) ORDER BY a.last_seen DESC, a.id DESC`,
	).Bind(dbx.Params{"task": taskID, "ids": encodedIDs})
	found, err := queryAssets(query)
	if err != nil {
		return nil, err
	}
	if err := assets.hydrateTaskAssetSources(taskID, found); err != nil {
		return nil, err
	}
	return found, nil
}
