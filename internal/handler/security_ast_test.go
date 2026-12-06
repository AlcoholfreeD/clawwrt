package handler

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/liudf0716/clawwrt/internal/sysutil"
)

// auditHandlerASTFile enforces Phase 2 mechanical security invariants on a single
// internal/handler Go source file:
//  1. Forbid shell-string execution (`exec.Run` / `exec.RunWithInput` or `exec.Command("sh", "-c", ...)`)
//     everywhere outside `sys.go:handleShell`.
//  2. Forbid `json.RawMessage(...)` return/conversion unless guarded by an enclosing
//     `if` statement whose condition calls `json.Valid(...)`.
//  3. Forbid permissive file modes (any group/other bits `perm & 0077 != 0`) on
//     `os.WriteFile` / `os.OpenFile` outside `writeOpenWrtVpnRoutesHotplugScript` (executable hotplug script).
func auditHandlerASTFile(filename string, src any) []string {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return []string{fmt.Sprintf("%s: parse error: %v", filename, err)}
	}

	base := filepath.Base(filename)
	var violations []string

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		funcName := fn.Name.Name
		auditStmtList(fset, base, funcName, fn.Body.List, false, &violations)
	}
	return violations
}

func exprContainsJSONValid(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if pkgIdent, ok := sel.X.(*ast.Ident); ok && pkgIdent.Name == "json" && sel.Sel.Name == "Valid" {
			found = true
			return false
		}
		return true
	})
	return found
}

func auditStmtList(fset *token.FileSet, base, funcName string, stmts []ast.Stmt, inJSONValidGuard bool, violations *[]string) {
	for _, stmt := range stmts {
		auditStmt(fset, base, funcName, stmt, inJSONValidGuard, violations)
	}
}

func auditStmt(fset *token.FileSet, base, funcName string, stmt ast.Stmt, inJSONValidGuard bool, violations *[]string) {
	if stmt == nil {
		return
	}
	switch s := stmt.(type) {
	case *ast.BlockStmt:
		auditStmtList(fset, base, funcName, s.List, inJSONValidGuard, violations)
	case *ast.IfStmt:
		if s.Init != nil {
			auditStmt(fset, base, funcName, s.Init, inJSONValidGuard, violations)
		}
		auditExpr(fset, base, funcName, s.Cond, inJSONValidGuard, violations)
		condHasValid := inJSONValidGuard || exprContainsJSONValid(s.Cond)
		auditStmt(fset, base, funcName, s.Body, condHasValid, violations)
		if s.Else != nil {
			auditStmt(fset, base, funcName, s.Else, inJSONValidGuard, violations)
		}
	case *ast.ForStmt:
		if s.Init != nil {
			auditStmt(fset, base, funcName, s.Init, inJSONValidGuard, violations)
		}
		if s.Cond != nil {
			auditExpr(fset, base, funcName, s.Cond, inJSONValidGuard, violations)
		}
		if s.Post != nil {
			auditStmt(fset, base, funcName, s.Post, inJSONValidGuard, violations)
		}
		auditStmt(fset, base, funcName, s.Body, inJSONValidGuard, violations)
	case *ast.RangeStmt:
		auditExpr(fset, base, funcName, s.X, inJSONValidGuard, violations)
		auditStmt(fset, base, funcName, s.Body, inJSONValidGuard, violations)
	case *ast.SwitchStmt:
		if s.Init != nil {
			auditStmt(fset, base, funcName, s.Init, inJSONValidGuard, violations)
		}
		if s.Tag != nil {
			auditExpr(fset, base, funcName, s.Tag, inJSONValidGuard, violations)
		}
		auditStmt(fset, base, funcName, s.Body, inJSONValidGuard, violations)
	case *ast.TypeSwitchStmt:
		if s.Init != nil {
			auditStmt(fset, base, funcName, s.Init, inJSONValidGuard, violations)
		}
		auditStmt(fset, base, funcName, s.Assign, inJSONValidGuard, violations)
		auditStmt(fset, base, funcName, s.Body, inJSONValidGuard, violations)
	case *ast.CaseClause:
		for _, e := range s.List {
			auditExpr(fset, base, funcName, e, inJSONValidGuard, violations)
		}
		auditStmtList(fset, base, funcName, s.Body, inJSONValidGuard, violations)
	case *ast.SelectStmt:
		auditStmt(fset, base, funcName, s.Body, inJSONValidGuard, violations)
	case *ast.CommClause:
		if s.Comm != nil {
			auditStmt(fset, base, funcName, s.Comm, inJSONValidGuard, violations)
		}
		auditStmtList(fset, base, funcName, s.Body, inJSONValidGuard, violations)
	case *ast.ReturnStmt:
		for _, r := range s.Results {
			auditExpr(fset, base, funcName, r, inJSONValidGuard, violations)
		}
	case *ast.AssignStmt:
		for _, r := range s.Rhs {
			auditExpr(fset, base, funcName, r, inJSONValidGuard, violations)
		}
	case *ast.ExprStmt:
		auditExpr(fset, base, funcName, s.X, inJSONValidGuard, violations)
	case *ast.GoStmt:
		auditExpr(fset, base, funcName, s.Call, inJSONValidGuard, violations)
	case *ast.DeferStmt:
		auditExpr(fset, base, funcName, s.Call, inJSONValidGuard, violations)
	case *ast.DeclStmt:
		if gd, ok := s.Decl.(*ast.GenDecl); ok {
			for _, spec := range gd.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, val := range vs.Values {
						auditExpr(fset, base, funcName, val, inJSONValidGuard, violations)
					}
				}
			}
		}
	case *ast.LabeledStmt:
		auditStmt(fset, base, funcName, s.Stmt, inJSONValidGuard, violations)
	}
}

func auditExpr(fset *token.FileSet, base, funcName string, expr ast.Expr, inJSONValidGuard bool, violations *[]string) {
	if expr == nil {
		return
	}
	ast.Inspect(expr, func(n ast.Node) bool {
		if fl, ok := n.(*ast.FuncLit); ok {
			auditStmtList(fset, base, funcName+"$closure", fl.Body.List, inJSONValidGuard, violations)
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pos := fset.Position(call.Pos())

		// Rule 1a: Ban `.Run(...)` / `.RunWithInput(...)` on Executor (`d.exec` / `exec`) outside sys.go:handleShell.
		if sel.Sel.Name == "Run" || sel.Sel.Name == "RunWithInput" {
			allowed := base == "sys.go" && funcName == "handleShell"
			if !allowed {
				*violations = append(*violations, fmt.Sprintf(
					"%s:%d (%s): forbidden shell execution %s(); use runArgs/RunArgs",
					base, pos.Line, funcName, sel.Sel.Name,
				))
			}
		}

		// Rule 1b: Ban `exec.Command("sh", "-c", ...)` / `exec.CommandContext(..., "sh", "-c", ...)` in handlers.
		if pkgIdent, ok := sel.X.(*ast.Ident); ok && pkgIdent.Name == "exec" &&
			(sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext") {
			for _, arg := range call.Args {
				if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					v, _ := strconv.Unquote(lit.Value)
					if v == "sh" || v == "/bin/sh" || v == "bash" || v == "-c" {
						*violations = append(*violations, fmt.Sprintf(
							"%s:%d (%s): forbidden direct shell invocation via os/exec.%s",
							base, pos.Line, funcName, sel.Sel.Name,
						))
						break
					}
				}
			}
		}

		// Rule 2: Ban `json.RawMessage(...)` conversion unless guarded by `json.Valid(...)`.
		if pkgIdent, ok := sel.X.(*ast.Ident); ok && pkgIdent.Name == "json" && sel.Sel.Name == "RawMessage" {
			if !inJSONValidGuard {
				*violations = append(*violations, fmt.Sprintf(
					"%s:%d (%s): unguarded json.RawMessage(...) cast; guard with json.Valid(...) or normalizeWdctlxResult",
					base, pos.Line, funcName,
				))
			}
		}

		// Rule 3: Require strict 0600 permissions (`perm & 0077 == 0`) on os.WriteFile / os.OpenFile
		// in handlers (except executable hotplug script in writeOpenWrtVpnRoutesHotplugScript).
		if pkgIdent, ok := sel.X.(*ast.Ident); ok && pkgIdent.Name == "os" &&
			(sel.Sel.Name == "WriteFile" || sel.Sel.Name == "OpenFile") {
			allowExecScript := base == "wifi_vpn.go" && funcName == "writeOpenWrtVpnRoutesHotplugScript"
			if !allowExecScript && len(call.Args) >= 3 {
				permArg := call.Args[len(call.Args)-1]
				lit, ok := permArg.(*ast.BasicLit)
				if !ok || lit.Kind != token.INT {
					*violations = append(*violations, fmt.Sprintf(
						"%s:%d (%s): os.%s must pass an explicit integer mode literal (0600)",
						base, pos.Line, funcName, sel.Sel.Name,
					))
				} else {
					mode, err := strconv.ParseUint(lit.Value, 0, 32)
					if err != nil || (mode&0o077) != 0 {
						*violations = append(*violations, fmt.Sprintf(
							"%s:%d (%s): os.%s uses overly permissive mode %s; must not grant group/other bits (use 0600)",
							base, pos.Line, funcName, sel.Sel.Name, lit.Value,
						))
					}
				}
			}
		}
		return true
	})
}

func TestHandlerSecurityASTInvariants(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read handler dir: %v", err)
	}
	checkedFiles := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		checkedFiles++
		if violations := auditHandlerASTFile(name, nil); len(violations) > 0 {
			t.Errorf("AST security violations in %s:\n  %s", name, strings.Join(violations, "\n  "))
		}
	}
	if checkedFiles == 0 {
		t.Fatal("expected at least one non-test handler .go file")
	}

	// Self-test negative mutations to ensure the AST gate catches regressions.
	negatives := []struct {
		name string
		file string
		src  string
		want string
	}{
		{
			name: "shell_run_outside_handleShell",
			file: "lan.go",
			src:  `package handler; func (d *Dispatcher) handleBad() { _, _ = d.exec.Run("uci show", 0) }`,
			want: "forbidden shell execution Run()",
		},
		{
			name: "unguarded_raw_message",
			file: "bpf_auth.go",
			src:  `package handler; import "encoding/json"; func (d *Dispatcher) handleBad(s string) any { return json.RawMessage(s) }`,
			want: "unguarded json.RawMessage",
		},
		{
			name: "world_readable_key_file",
			file: "wifi_vpn.go",
			src:  `package handler; import "os"; func (d *Dispatcher) handleBad(p string, b []byte) error { return os.WriteFile(p, b, 0644) }`,
			want: "overly permissive mode 0644",
		},
	}
	for _, tc := range negatives {
		got := auditHandlerASTFile(tc.file, tc.src)
		if len(got) == 0 || !strings.Contains(strings.Join(got, "\n"), tc.want) {
			t.Fatalf("negative AST self-test %q failed: got=%v, want substring=%q", tc.name, got, tc.want)
		}
	}
}

func TestCLIRoutesRegisteredInDispatcher(t *testing.T) {
	cliPath := filepath.Join("..", "..", "cmd", "clawwrt-cli", "main.go")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, cliPath, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", cliPath, err)
	}

	d := NewDispatcher(sysutil.NewUCI(), sysutil.NewExecutor(), sysutil.NewWdctlxClient())
	foundOps := make(map[string]struct{})

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		if fn.Name.Name != "resolveCLICommand" && fn.Name.Name != "resolveDiagnoseOp" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			ret, ok := n.(*ast.ReturnStmt)
			if !ok || len(ret.Results) == 0 {
				return true
			}
			lit, ok := ret.Results[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			op, err := strconv.Unquote(lit.Value)
			if err != nil || op == "" {
				return true
			}
			foundOps[op] = struct{}{}
			if _, exists := d.routes[op]; !exists {
				t.Errorf("%s emits unregistered Dispatcher op %q", fn.Name.Name, op)
			}
			return true
		})
	}

	if len(foundOps) < 8 {
		t.Fatalf("expected at least 8 CLI shortcut ops in %s, found %d", cliPath, len(foundOps))
	}
}
