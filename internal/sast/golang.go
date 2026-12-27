package sast

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

var (
	goCommand   = rule{"KSCAN-GO-001", "Command built from request data", domain.SeverityCritical, "high", "CWE-78", "Data from an external request reaches an operating system command.", "Pass a fixed program name and validate each argument against an allowlist. Do not pass external data to a shell."}
	goSQL       = rule{"KSCAN-GO-002", "SQL query built from request data", domain.SeverityHigh, "high", "CWE-89", "Data from an external request becomes part of a SQL statement.", "Use placeholders and pass the values as query arguments."}
	goPath      = rule{"KSCAN-GO-003", "File path built from request data", domain.SeverityHigh, "medium", "CWE-22", "Data from an external request selects a file.", "Open files through os.Root, or reject the value unless filepath.IsLocal accepts it."}
	goSSRF      = rule{"KSCAN-GO-004", "Outgoing request to a caller-supplied address", domain.SeverityHigh, "medium", "CWE-918", "Data from an external request selects the destination of an outgoing request.", "Choose the destination from an allowlist, and block private and link-local addresses."}
	goXSS       = rule{"KSCAN-GO-005", "Unescaped request data in HTML", domain.SeverityMedium, "medium", "CWE-79", "Data from an external request is written to a response without escaping.", "Render the value with html/template and do not convert it to template.HTML."}
	goRedirect  = rule{"KSCAN-GO-006", "Redirect to a caller-supplied address", domain.SeverityMedium, "medium", "CWE-601", "Data from an external request selects a redirect target.", "Redirect only to relative paths or to an allowlist of hosts."}
	goTLS       = rule{"KSCAN-GO-010", "TLS certificate verification is disabled", domain.SeverityHigh, "high", "CWE-295", "InsecureSkipVerify accepts any server certificate.", "Remove InsecureSkipVerify. Add a private CA to RootCAs when the server needs one."}
	goHash      = rule{"KSCAN-GO-011", "Weak hash function", domain.SeverityLow, "medium", "CWE-328", "MD5 and SHA-1 do not resist collisions.", "Use SHA-256 for integrity. Use bcrypt, scrypt, or Argon2 for passwords."}
	goNoTimeout = rule{"KSCAN-GO-012", "HTTP server without timeouts", domain.SeverityLow, "high", "CWE-400", "The helper starts a server that has no read or header timeout.", "Create an http.Server and set ReadHeaderTimeout."}
)

// scanGo follows request data inside one function at a time. It does not
// follow calls between functions, so a clean result is not proof of safety.
func scanGo(file *source) error {
	files := token.NewFileSet()
	parsed, err := parser.ParseFile(files, file.path, file.content, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	analysis := &goAnalysis{file: file, files: files, imports: map[string]string{}}
	for _, item := range parsed.Imports {
		path, err := strconv.Unquote(item.Path.Value)
		if err != nil {
			continue
		}
		name := path[strings.LastIndex(path, "/")+1:]
		if item.Name != nil {
			name = item.Name.Name
		} else if len(name) > 1 && name[0] == 'v' && strings.Trim(name[1:], "0123456789") == "" {
			// A major version suffix is not the package name.
			parent := strings.TrimSuffix(path, "/"+name)
			name = parent[strings.LastIndex(parent, "/")+1:]
		}
		analysis.imports[name] = path
	}
	ast.Inspect(parsed, analysis.configuration)
	for _, declaration := range parsed.Decls {
		if function, ok := declaration.(*ast.FuncDecl); ok && function.Body != nil {
			analysis.function(function)
		}
	}
	return nil
}

type goAnalysis struct {
	file    *source
	files   *token.FileSet
	imports map[string]string
	// requests names variables that carry an incoming request.
	requests map[string]string
	writers  map[string]struct{}
	tainted  map[string][]domain.CodeLocation
	reported map[token.Pos]struct{}
}

func (analysis *goAnalysis) line(position token.Pos) (int, int) {
	place := analysis.files.Position(position)
	return place.Line, place.Column
}

// call returns the import path and name of a package function, or an empty
// path and the method name.
func (analysis *goAnalysis) call(expression ast.Expr) (string, string) {
	selector, ok := expression.(*ast.SelectorExpr)
	if !ok {
		return "", ""
	}
	if identifier, ok := selector.X.(*ast.Ident); ok {
		if path, found := analysis.imports[identifier.Name]; found {
			return path, selector.Sel.Name
		}
	}
	return "", selector.Sel.Name
}

// configuration finds unsafe settings that do not depend on data flow.
func (analysis *goAnalysis) configuration(node ast.Node) bool {
	switch node := node.(type) {
	case *ast.KeyValueExpr:
		if key, ok := node.Key.(*ast.Ident); ok && key.Name == "InsecureSkipVerify" && isTrue(node.Value) {
			line, column := analysis.line(node.Pos())
			analysis.file.report(goTLS, line, column)
		}
	case *ast.AssignStmt:
		for index, target := range node.Lhs {
			selector, ok := target.(*ast.SelectorExpr)
			if ok && selector.Sel.Name == "InsecureSkipVerify" && index < len(node.Rhs) && isTrue(node.Rhs[index]) {
				line, column := analysis.line(node.Pos())
				analysis.file.report(goTLS, line, column)
			}
		}
	case *ast.CallExpr:
		path, name := analysis.call(node.Fun)
		line, column := analysis.line(node.Pos())
		switch {
		case path == "crypto/md5" && (name == "New" || name == "Sum"), path == "crypto/sha1" && (name == "New" || name == "Sum"):
			analysis.file.report(goHash, line, column)
		case path == "net/http" && (name == "ListenAndServe" || name == "ListenAndServeTLS"):
			analysis.file.report(goNoTimeout, line, column)
		}
	}
	return true
}

func isTrue(expression ast.Expr) bool {
	identifier, ok := expression.(*ast.Ident)
	return ok && identifier.Name == "true"
}

func (analysis *goAnalysis) function(function *ast.FuncDecl) {
	analysis.requests, analysis.writers = map[string]string{}, map[string]struct{}{}
	analysis.tainted, analysis.reported = map[string][]domain.CodeLocation{}, map[token.Pos]struct{}{}
	ast.Inspect(function, func(node ast.Node) bool {
		if signature, ok := node.(*ast.FuncType); ok && signature.Params != nil {
			for _, field := range signature.Params.List {
				analysis.parameter(field)
			}
		}
		return true
	})
	analysis.block(function.Body.List, true)
}

func (analysis *goAnalysis) parameter(field *ast.Field) {
	expression := field.Type
	if pointer, ok := expression.(*ast.StarExpr); ok {
		expression = pointer.X
	}
	path, name := analysis.call(expression)
	kind := ""
	switch {
	case path == "net/http" && name == "Request":
		kind = "http"
	case strings.HasSuffix(path, "gin-gonic/gin") && name == "Context", strings.Contains(path, "labstack/echo") && name == "Context", strings.Contains(path, "gofiber/fiber") && name == "Ctx":
		kind = "framework"
	case path == "net/http" && name == "ResponseWriter":
		for _, identifier := range field.Names {
			analysis.writers[identifier.Name] = struct{}{}
		}
	}
	if kind != "" {
		for _, identifier := range field.Names {
			analysis.requests[identifier.Name] = kind
		}
	}
}

// block walks statements in order. unconditional is true while every earlier
// statement certainly ran, which is when a clean assignment removes taint.
func (analysis *goAnalysis) block(statements []ast.Stmt, unconditional bool) {
	for _, statement := range statements {
		analysis.statement(statement, unconditional)
	}
}

// loop walks the body twice, because a value can reach an earlier line in the
// next iteration.
func (analysis *goAnalysis) loop(body *ast.BlockStmt) {
	analysis.block(body.List, false)
	analysis.block(body.List, false)
}

func (analysis *goAnalysis) statement(statement ast.Stmt, unconditional bool) {
	switch statement := statement.(type) {
	case nil:
	case *ast.BlockStmt:
		analysis.block(statement.List, unconditional)
	case *ast.LabeledStmt:
		analysis.statement(statement.Stmt, unconditional)
	case *ast.IfStmt:
		analysis.statement(statement.Init, unconditional)
		analysis.sinks(statement.Cond)
		analysis.block(statement.Body.List, false)
		analysis.statement(statement.Else, false)
		analysis.guard(statement)
	case *ast.ForStmt:
		analysis.statement(statement.Init, unconditional)
		if statement.Cond != nil {
			analysis.sinks(statement.Cond)
		}
		analysis.loop(statement.Body)
		analysis.statement(statement.Post, false)
	case *ast.RangeStmt:
		analysis.sinks(statement.X)
		if trace := analysis.taint(statement.X); trace != nil {
			analysis.assign(statement.Key, trace, false, statement.Pos())
			analysis.assign(statement.Value, trace, false, statement.Pos())
		}
		analysis.loop(statement.Body)
	case *ast.SwitchStmt:
		analysis.statement(statement.Init, unconditional)
		if statement.Tag != nil {
			analysis.sinks(statement.Tag)
		}
		analysis.block(statement.Body.List, false)
	case *ast.TypeSwitchStmt:
		analysis.statement(statement.Init, unconditional)
		analysis.statement(statement.Assign, false)
		analysis.block(statement.Body.List, false)
	case *ast.SelectStmt:
		analysis.block(statement.Body.List, false)
	case *ast.CaseClause:
		analysis.block(statement.Body, false)
	case *ast.CommClause:
		analysis.statement(statement.Comm, false)
		analysis.block(statement.Body, false)
	case *ast.AssignStmt:
		for _, value := range statement.Rhs {
			analysis.sinks(value)
		}
		for index, target := range statement.Lhs {
			value := statement.Rhs[0]
			if len(statement.Rhs) == len(statement.Lhs) {
				value = statement.Rhs[index]
			}
			trace := analysis.taint(value)
			if statement.Tok != token.ASSIGN && statement.Tok != token.DEFINE && trace == nil {
				continue // "x += clean" keeps the state of x.
			}
			analysis.assign(target, trace, unconditional, statement.Pos())
		}
	case *ast.DeclStmt:
		declaration, ok := statement.Decl.(*ast.GenDecl)
		if !ok {
			return
		}
		for _, specification := range declaration.Specs {
			if values, ok := specification.(*ast.ValueSpec); ok {
				for index, name := range values.Names {
					if index < len(values.Values) {
						analysis.sinks(values.Values[index])
						analysis.assign(name, analysis.taint(values.Values[index]), unconditional, name.Pos())
					}
				}
			}
		}
	default:
		analysis.sinks(statement)
	}
}

// guard clears a value after "if !filepath.IsLocal(x) { return }".
func (analysis *goAnalysis) guard(statement *ast.IfStmt) {
	if len(statement.Body.List) == 0 {
		return
	}
	if _, returns := statement.Body.List[len(statement.Body.List)-1].(*ast.ReturnStmt); !returns {
		return
	}
	ast.Inspect(statement.Cond, func(node ast.Node) bool {
		negation, ok := node.(*ast.UnaryExpr)
		if !ok || negation.Op != token.NOT {
			return true
		}
		if call, ok := negation.X.(*ast.CallExpr); ok && len(call.Args) == 1 {
			if path, name := analysis.call(call.Fun); path == "path/filepath" && name == "IsLocal" {
				if identifier, ok := call.Args[0].(*ast.Ident); ok {
					delete(analysis.tainted, identifier.Name)
				}
			}
		}
		return true
	})
}

func (analysis *goAnalysis) assign(target ast.Expr, trace []domain.CodeLocation, unconditional bool, position token.Pos) {
	identifier, ok := target.(*ast.Ident)
	if !ok || identifier.Name == "_" {
		return
	}
	if trace == nil {
		if unconditional {
			delete(analysis.tainted, identifier.Name)
		}
		return
	}
	line, _ := analysis.line(position)
	if trace[len(trace)-1].Line != line {
		trace = append(trace[:len(trace):len(trace)], domain.CodeLocation{Line: line, Message: "The value is stored in " + identifier.Name + "."})
	}
	const longest = 12
	if len(trace) <= longest {
		analysis.tainted[identifier.Name] = trace
	}
}

var goRequestFields = map[string]struct{}{"URL": {}, "Body": {}, "Header": {}, "Form": {}, "PostForm": {}, "MultipartForm": {}, "Host": {}, "RequestURI": {}, "Trailer": {}}
var goRequestMethods = map[string]struct{}{"FormValue": {}, "PostFormValue": {}, "PathValue": {}, "Cookie": {}, "Cookies": {}, "UserAgent": {}, "Referer": {}, "FormFile": {}, "BasicAuth": {}}
var goFrameworkMethods = map[string]struct{}{"Query": {}, "DefaultQuery": {}, "Param": {}, "Params": {}, "PostForm": {}, "DefaultPostForm": {}, "GetHeader": {}, "QueryParam": {}, "FormValue": {}, "GetRawData": {}, "Get": {}}

// goSanitizers return values that cannot carry the injection further.
var goSanitizers = map[string]struct{}{
	"strconv.Atoi": {}, "strconv.ParseInt": {}, "strconv.ParseUint": {}, "strconv.ParseFloat": {}, "strconv.ParseBool": {}, "strconv.Quote": {},
	"path/filepath.Base": {}, "path.Base": {}, "net/url.QueryEscape": {}, "net/url.PathEscape": {}, "html.EscapeString": {}, "html/template.HTMLEscapeString": {},
	"github.com/google/uuid.Parse": {}, "github.com/google/uuid.MustParse": {},
}

// taint returns how request data reaches an expression, or nil.
func (analysis *goAnalysis) taint(expression ast.Expr) []domain.CodeLocation {
	source := func(position token.Pos, what string) []domain.CodeLocation {
		line, _ := analysis.line(position)
		return []domain.CodeLocation{{Line: line, Message: "External data enters through " + what + "."}}
	}
	switch expression := expression.(type) {
	case *ast.Ident:
		return analysis.tainted[expression.Name]
	case *ast.SelectorExpr:
		if identifier, ok := expression.X.(*ast.Ident); ok {
			if analysis.requests[identifier.Name] == "http" {
				if _, found := goRequestFields[expression.Sel.Name]; found {
					return source(expression.Pos(), identifier.Name+"."+expression.Sel.Name)
				}
				return nil
			}
			if analysis.imports[identifier.Name] == "os" && expression.Sel.Name == "Args" {
				// Command-line arguments come from the operator, not an attacker.
				return nil
			}
		}
		return analysis.taint(expression.X)
	case *ast.CallExpr:
		path, name := analysis.call(expression.Fun)
		if _, clean := goSanitizers[path+"."+name]; clean {
			return nil
		}
		if identifier, ok := expression.Fun.(*ast.Ident); ok && (identifier.Name == "len" || identifier.Name == "cap" || identifier.Name == "int" || identifier.Name == "int64") {
			return nil
		}
		if strings.HasSuffix(path, "gorilla/mux") && name == "Vars" {
			return source(expression.Pos(), "mux.Vars")
		}
		if strings.Contains(path, "go-chi/chi") && name == "URLParam" {
			return source(expression.Pos(), "chi.URLParam")
		}
		if selector, ok := expression.Fun.(*ast.SelectorExpr); ok && path == "" {
			if identifier, ok := selector.X.(*ast.Ident); ok {
				switch analysis.requests[identifier.Name] {
				case "http":
					if _, found := goRequestMethods[name]; found {
						return source(expression.Pos(), identifier.Name+"."+name)
					}
					return nil
				case "framework":
					if _, found := goFrameworkMethods[name]; found {
						return source(expression.Pos(), identifier.Name+"."+name)
					}
					return nil
				}
			}
			if trace := analysis.taint(selector.X); trace != nil {
				return trace
			}
		}
		for _, argument := range expression.Args {
			if trace := analysis.taint(argument); trace != nil {
				return trace
			}
		}
	case *ast.BinaryExpr:
		if expression.Op != token.ADD {
			return nil
		}
		if trace := analysis.taint(expression.X); trace != nil {
			return trace
		}
		return analysis.taint(expression.Y)
	case *ast.ParenExpr:
		return analysis.taint(expression.X)
	case *ast.StarExpr:
		return analysis.taint(expression.X)
	case *ast.UnaryExpr:
		return analysis.taint(expression.X)
	case *ast.IndexExpr:
		return analysis.taint(expression.X)
	case *ast.SliceExpr:
		return analysis.taint(expression.X)
	case *ast.TypeAssertExpr:
		return analysis.taint(expression.X)
	case *ast.CompositeLit:
		for _, element := range expression.Elts {
			if pair, ok := element.(*ast.KeyValueExpr); ok {
				element = pair.Value
			}
			if trace := analysis.taint(element); trace != nil {
				return trace
			}
		}
	}
	return nil
}

// sinks reports dangerous calls inside a node.
func (analysis *goAnalysis) sinks(node ast.Node) {
	ast.Inspect(node, func(child ast.Node) bool {
		switch child := child.(type) {
		case *ast.FuncLit:
			analysis.block(child.Body.List, false)
			return false
		case *ast.CallExpr:
			analysis.sink(child)
		}
		return true
	})
}

func (analysis *goAnalysis) sink(call *ast.CallExpr) {
	path, name := analysis.call(call.Fun)
	argument := func(index int) ast.Expr {
		if index < len(call.Args) {
			return call.Args[index]
		}
		return nil
	}
	check := func(definition rule, expression ast.Expr) {
		if expression == nil {
			return
		}
		trace := analysis.taint(expression)
		if _, duplicate := analysis.reported[call.Pos()]; trace == nil || duplicate {
			return
		}
		analysis.reported[call.Pos()] = struct{}{}
		line, column := analysis.line(call.Pos())
		steps := append(trace[:len(trace):len(trace)], domain.CodeLocation{Line: line, Message: fmt.Sprintf("The value reaches %s.", name)})
		analysis.file.report(definition, line, column, steps...)
	}
	switch path {
	case "os/exec":
		if name == "Command" || name == "CommandContext" {
			for _, item := range call.Args {
				check(goCommand, item)
			}
		}
	case "os":
		switch name {
		case "Open", "OpenFile", "ReadFile", "WriteFile", "Create", "Remove", "RemoveAll", "ReadDir", "Mkdir", "MkdirAll":
			check(goPath, argument(0))
		case "Rename":
			check(goPath, argument(0))
			check(goPath, argument(1))
		}
	case "io/ioutil":
		if name == "ReadFile" || name == "WriteFile" || name == "ReadDir" {
			check(goPath, argument(0))
		}
	case "net/http":
		switch name {
		case "ServeFile":
			check(goPath, argument(2))
		case "Get", "Head", "Post", "PostForm":
			check(goSSRF, argument(0))
		case "NewRequest":
			check(goSSRF, argument(1))
		case "NewRequestWithContext":
			check(goSSRF, argument(2))
		case "Redirect":
			check(goRedirect, argument(2))
		}
	case "html/template":
		if name == "HTML" || name == "JS" || name == "URL" || name == "HTMLAttr" {
			check(goXSS, argument(0))
		}
	case "fmt":
		if strings.HasPrefix(name, "Fprint") {
			if writer, ok := argument(0).(*ast.Ident); ok {
				if _, response := analysis.writers[writer.Name]; response {
					for _, item := range call.Args[1:] {
						check(goXSS, item)
					}
				}
			}
		}
	case "":
		// Database methods are recognized by name, because types are not resolved.
		position := -1
		switch name {
		case "Query", "QueryRow", "Exec", "Prepare", "Raw":
			position = 0
		case "QueryContext", "QueryRowContext", "ExecContext", "PrepareContext":
			position = 1
		}
		if selector, ok := call.Fun.(*ast.SelectorExpr); ok && position >= 0 {
			receiver, simple := selector.X.(*ast.Ident)
			if simple && (analysis.requests[receiver.Name] != "" || analysis.tainted[receiver.Name] != nil) {
				return
			}
			check(goSQL, argument(position))
		}
	}
}
