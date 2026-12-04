// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package astgo implements structural Go AST SAST analysis using Go's standard
// library parser and AST packages to detect taint flows, insecure TLS configs,
// and unbounded HTTP server configurations without executing scanned code.
package astgo

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/styles"
)

const (
	scannerName    = "code"
	ruleSetVersion = "1.5.0"
	maxEvidenceLen = 140
)

// Rule IDs emitted by the Go AST analyzer.
const (
	RuleHTTPInputToSink     = "AST-GO-001"
	RuleInsecureTLSConfig   = "AST-GO-002"
	RuleUnboundedHTTPServer = "AST-GO-003"
)

// ScanOptions configures a Go AST SAST scan.
type ScanOptions struct {
	Target   string
	Config   config.Config
	Excludes []string
}

// ScanResult holds sanitized Go AST findings and diagnostics.
type ScanResult struct {
	Target         string
	RuleSetVersion string
	FilesScanned   int
	FilesSkipped   int
	Findings       []findings.Finding
	Diagnostics    []findings.Diagnostic
}

// Scanner performs structural and intra-procedural taint analysis on Go files.
type Scanner struct{}

// NewScanner initializes a Go AST SAST scanner.
func NewScanner() *Scanner {
	return &Scanner{}
}

// Scan parses `.go` files inside opts.Target and emits deterministic findings.
func (s *Scanner) Scan(ctx context.Context, opts ScanOptions) (ScanResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	excludes := make([]string, 0, len(opts.Config.Scan.Exclude)+len(opts.Excludes))
	excludes = append(excludes, opts.Config.Scan.Exclude...)
	excludes = append(excludes, opts.Excludes...)

	walkRes, err := engine.Walk(ctx, engine.WalkOptions{
		Root:             opts.Target,
		Excludes:         excludes,
		AllowlistPaths:   opts.Config.Allowlist.Paths,
		MaxFileSizeBytes: opts.Config.Scan.MaxFileSizeBytes,
		FollowSymlinks:   opts.Config.Scan.FollowSymlinks,
		ScannerName:      scannerName,
	})
	if err != nil {
		return ScanResult{}, err
	}

	var list []findings.Finding
	diags := append([]findings.Diagnostic(nil), walkRes.Diagnostics...)

	for _, entry := range walkRes.Files {
		if err := ctx.Err(); err != nil {
			return ScanResult{}, err
		}
		if strings.ToLower(filepath.Ext(entry.RelPath)) != ".go" {
			continue
		}

		// #nosec G304 -- entry.AbsPath is canonicalized and bounded by engine.Walk.
		src, readErr := os.ReadFile(entry.AbsPath)
		if readErr != nil {
			diags = append(diags, findings.Diagnostic{
				Level:     findings.DiagWarn,
				Code:      "READ_ERROR",
				Message:   readErr.Error(),
				Path:      entry.RelPath,
				Scanner:   scannerName,
				Timestamp: time.Now().UTC(),
			})
			continue
		}

		fileFindings, fileDiags := analyzeSource(entry.RelPath, src, opts.Config)
		list = append(list, fileFindings...)
		diags = append(diags, fileDiags...)
	}

	engine.SortFindings(list)
	return ScanResult{
		Target:         walkRes.Root,
		RuleSetVersion: ruleSetVersion,
		FilesScanned:   len(walkRes.Files),
		FilesSkipped:   walkRes.FilesSkipped,
		Findings:       list,
		Diagnostics:    diags,
	}, nil
}

type astRuleMeta struct {
	ID          string
	Title       string
	Description string
	Severity    findings.Severity
	Confidence  findings.Confidence
	Remediation string
	References  []string
}

var ruleCatalog = map[string]astRuleMeta{
	RuleHTTPInputToSink: {
		ID:          RuleHTTPInputToSink,
		Title:       "Untrusted HTTP Request Input Reaches Sensitive Sink",
		Description: "An HTTP request value (query, form, header, or path param) flows into a command, SQL query, or file operation without evident parameterization or sanitization.",
		Severity:    findings.SeverityHigh,
		Confidence:  findings.ConfidenceHigh,
		Remediation: "Use parameterized SQL queries (?/$1 placeholders), fixed allowlists for command/file arguments, and filepath.Clean with strict base-directory containment.",
		References:  []string{"CWE-89", "CWE-78", "CWE-22"},
	},
	RuleInsecureTLSConfig: {
		ID:          RuleInsecureTLSConfig,
		Title:       "TLS Certificate Verification Disabled in AST (InsecureSkipVerify)",
		Description: "tls.Config sets InsecureSkipVerify: true, disabling X.509 certificate validation and exposing connections to MiTM attacks.",
		Severity:    findings.SeverityHigh,
		Confidence:  findings.ConfidenceHigh,
		Remediation: "Remove InsecureSkipVerify: true in production code and configure custom RootCAs or MinVersion tls.VersionTLS12 instead.",
		References:  []string{"CWE-295"},
	},
	RuleUnboundedHTTPServer: {
		ID:          RuleUnboundedHTTPServer,
		Title:       "HTTP Server Missing ReadHeaderTimeout / ReadTimeout",
		Description: "An HTTP server is configured without ReadHeaderTimeout or calls http.ListenAndServe directly, exposing the listener to Slowloris connection exhaustion.",
		Severity:    findings.SeverityMedium,
		Confidence:  findings.ConfidenceHigh,
		Remediation: "Instantiate http.Server with explicit ReadHeaderTimeout (e.g. 5*time.Second) and ReadTimeout instead of relying on unbounded defaults.",
		References:  []string{"CWE-400"},
	},
}

func analyzeSource(relPath string, src []byte, cfg config.Config) ([]findings.Finding, []findings.Diagnostic) {
	fset := token.NewFileSet()
	fileAST, err := parser.ParseFile(fset, relPath, src, parser.ParseComments)
	if err != nil {
		return nil, []findings.Diagnostic{{
			Level:     findings.DiagInfo,
			Code:      "AST_PARSE_SKIPPED",
			Message:   fmt.Sprintf("Skipped Go AST parsing: %v", err),
			Path:      relPath,
			Scanner:   scannerName,
			Timestamp: time.Now().UTC(),
		}}
	}

	lines := strings.Split(string(src), "\n")
	isTestFile := strings.HasSuffix(strings.ToLower(filepath.Base(relPath)), "_test.go")

	var out []findings.Finding
	var diags []findings.Diagnostic
	seen := make(map[string]struct{})

	emit := func(ruleID string, pos token.Pos, node ast.Node) {
		if slices.Contains(cfg.Rules.Disabled, ruleID) {
			return
		}
		if reason, ok := engine.MatchRuleAllowlist(ruleID, relPath, cfg.Allowlist.Rules); ok {
			diags = append(diags, findings.Diagnostic{
				Level:     findings.DiagInfo,
				Code:      "SUPPRESSED_FINDING",
				Message:   fmt.Sprintf("Suppressed %s via allowlist (%s)", ruleID, reason),
				Path:      relPath,
				Scanner:   scannerName,
				Timestamp: time.Now().UTC(),
			})
			return
		}

		position := fset.Position(pos)
		lineNum := position.Line
		if lineNum <= 0 {
			lineNum = 1
		}
		rawLine := ""
		if lineNum-1 < len(lines) {
			rawLine = lines[lineNum-1]
			if ignoredRule, reason := engine.ParseInlineIgnore(rawLine); strings.EqualFold(ignoredRule, ruleID) {
				diags = append(diags, findings.Diagnostic{
					Level:     findings.DiagInfo,
					Code:      "SUPPRESSED_FINDING",
					Message:   fmt.Sprintf("Suppressed %s via inline directive (%s)", ruleID, reason),
					Path:      relPath,
					Scanner:   scannerName,
					Timestamp: time.Now().UTC(),
				})
				return
			}
		}

		key := fmt.Sprintf("%d:%s", lineNum, ruleID)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}

		meta := ruleCatalog[ruleID]
		sev := meta.Severity
		conf := meta.Confidence
		evidence := formatNode(fset, node)
		if evidence == "" {
			evidence = strings.TrimSpace(rawLine)
		}
		evidence = truncateEvidence(styles.SanitizeText(evidence))
		if isTestFile {
			conf = findings.ConfidenceLow
			if sev.Rank() > findings.SeverityLow.Rank() {
				sev = findings.SeverityLow
			}
			evidence = "[AST in test file] " + evidence
		}

		out = append(out, findings.Finding{
			ID:          findings.NewID(ruleID, relPath, lineNum, evidence),
			RuleID:      ruleID,
			Module:      scannerName,
			Title:       meta.Title,
			Description: meta.Description,
			Severity:    sev,
			Confidence:  conf,
			Path:        relPath,
			Line:        lineNum,
			Evidence:    evidence,
			Remediation: meta.Remediation,
			References:  append([]string(nil), meta.References...),
		})
	}

	// Track file-wide AST structural issues plus per-function taint flow.
	ast.Inspect(fileAST, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			if isTLSConfigLit(node) && hasInsecureSkipVerifyTrue(node) {
				emit(RuleInsecureTLSConfig, node.Pos(), node)
			}
			if isHTTPServerLit(node) && !hasServerTimeoutField(node) {
				emit(RuleUnboundedHTTPServer, node.Pos(), node)
			}
		case *ast.AssignStmt:
			if len(node.Lhs) == 1 && len(node.Rhs) == 1 {
				if sel, ok := node.Lhs[0].(*ast.SelectorExpr); ok && sel.Sel.Name == "InsecureSkipVerify" && isTrueIdent(node.Rhs[0]) {
					emit(RuleInsecureTLSConfig, node.Pos(), node)
				}
			}
		case *ast.CallExpr:
			if isListenAndServeCall(node) {
				emit(RuleUnboundedHTTPServer, node.Pos(), node)
			}
		case *ast.FuncDecl:
			if node.Body != nil {
				inspectFuncTaint(node.Body, func(pos token.Pos, call *ast.CallExpr) {
					emit(RuleHTTPInputToSink, pos, call)
				})
			}
		case *ast.FuncLit:
			if node.Body != nil {
				inspectFuncTaint(node.Body, func(pos token.Pos, call *ast.CallExpr) {
					emit(RuleHTTPInputToSink, pos, call)
				})
			}
		}
		return true
	})

	return out, diags
}

func inspectFuncTaint(body *ast.BlockStmt, onSink func(token.Pos, *ast.CallExpr)) {
	tainted := make(map[string]bool)

	ast.Inspect(body, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.FuncLit:
			// Nested FuncLit is inspected separately in the outer AST walk.
			return false
		case *ast.AssignStmt:
			for i, rhs := range stmt.Rhs {
				if exprIsTainted(rhs, tainted) && i < len(stmt.Lhs) {
					if id, ok := stmt.Lhs[i].(*ast.Ident); ok && id.Name != "_" {
						tainted[id.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			for i, rhs := range stmt.Values {
				if exprIsTainted(rhs, tainted) && i < len(stmt.Names) {
					if stmt.Names[i].Name != "_" {
						tainted[stmt.Names[i].Name] = true
					}
				}
			}
		case *ast.CallExpr:
			if isDangerousTaintedCall(stmt, tainted) {
				onSink(stmt.Pos(), stmt)
			}
		}
		return true
	})
}

func exprIsTainted(expr ast.Expr, tainted map[string]bool) bool {
	if expr == nil {
		return false
	}
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		switch node := n.(type) {
		case *ast.Ident:
			if tainted[node.Name] {
				found = true
				return false
			}
		case *ast.CallExpr:
			if isHTTPInputCall(node) {
				found = true
				return false
			}
		case *ast.SelectorExpr:
			if selName := selectorPath(node); strings.HasSuffix(selName, ".URL.Path") ||
				strings.HasSuffix(selName, ".URL.RawQuery") ||
				strings.HasSuffix(selName, ".RequestURI") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func isHTTPInputCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	method := sel.Sel.Name
	switch method {
	case "FormValue", "PostFormValue", "PathValue":
		return true
	case "Get":
		// Match r.URL.Query().Get(...) or r.Header.Get(...)
		if inner, ok := sel.X.(*ast.CallExpr); ok {
			if innerSel, ok := inner.Fun.(*ast.SelectorExpr); ok && innerSel.Sel.Name == "Query" {
				return true
			}
		}
		if innerSel, ok := sel.X.(*ast.SelectorExpr); ok && (innerSel.Sel.Name == "Header" || innerSel.Sel.Name == "Form" || innerSel.Sel.Name == "PostForm") {
			return true
		}
	}
	return false
}

func isDangerousTaintedCall(call *ast.CallExpr, tainted map[string]bool) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) == 0 {
		return false
	}
	pkgIdent, hasPkg := sel.X.(*ast.Ident)
	method := sel.Sel.Name

	if hasPkg {
		switch pkgIdent.Name + "." + method {
		case "exec.Command":
			for _, arg := range call.Args {
				if exprIsTainted(arg, tainted) {
					return true
				}
			}
		case "exec.CommandContext":
			for i := 1; i < len(call.Args); i++ {
				if exprIsTainted(call.Args[i], tainted) {
					return true
				}
			}
		case "os.Open", "os.ReadFile", "os.WriteFile", "os.Create":
			return exprIsTainted(call.Args[0], tainted)
		}
	}

	switch method {
	case "Query", "QueryRow", "Exec":
		return exprIsTainted(call.Args[0], tainted)
	case "QueryContext", "QueryRowContext", "ExecContext":
		if len(call.Args) >= 2 {
			return exprIsTainted(call.Args[1], tainted)
		}
	}
	return false
}

func isTLSConfigLit(lit *ast.CompositeLit) bool {
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "tls" && sel.Sel.Name == "Config"
}

func hasInsecureSkipVerifyTrue(lit *ast.CompositeLit) bool {
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "InsecureSkipVerify" && isTrueIdent(kv.Value) {
			return true
		}
	}
	return false
}

func isHTTPServerLit(lit *ast.CompositeLit) bool {
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "http" && sel.Sel.Name == "Server"
}

func hasServerTimeoutField(lit *ast.CompositeLit) bool {
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if k, ok := kv.Key.(*ast.Ident); ok {
			if k.Name == "ReadHeaderTimeout" || k.Name == "ReadTimeout" {
				return true
			}
		}
	}
	return false
}

func isListenAndServeCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "http" && (sel.Sel.Name == "ListenAndServe" || sel.Sel.Name == "ListenAndServeTLS")
}

func isTrueIdent(expr ast.Expr) bool {
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "true"
}

func selectorPath(sel *ast.SelectorExpr) string {
	switch x := sel.X.(type) {
	case *ast.Ident:
		return x.Name + "." + sel.Sel.Name
	case *ast.SelectorExpr:
		return selectorPath(x) + "." + sel.Sel.Name
	default:
		return sel.Sel.Name
	}
}

func formatNode(fset *token.FileSet, node ast.Node) string {
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, fset, node); err != nil {
		return ""
	}
	return strings.Join(strings.Fields(buf.String()), " ")
}

func truncateEvidence(s string) string {
	if len(s) <= maxEvidenceLen {
		return s
	}
	return s[:maxEvidenceLen] + "..."
}
