package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
	"testing"
)

var libechRequiredSymbols = []string{
	"ECHDoRequest",
	"ECHFreeBytes",
	"ECHFreeString",
	"ECHGetLog",
	"ECHGetLogCount",
	"ECHInit",
	"ECHInitLastError",
	"ECHInitReady",
	"ECHInitSync",
	"ECHSetDoHConfig",
	"ECHSetDohURL",
	"ECHSetIPMode",
}

func TestLibECHExportsAllRequiredSymbols(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("failed to parse libech/main.go: %v", err)
	}
	got := map[string]bool{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Doc == nil {
			continue
		}
		for _, c := range fn.Doc.List {
			if strings.HasPrefix(c.Text, "//export ") {
				got[strings.TrimSpace(strings.TrimPrefix(c.Text, "//export "))] = true
			}
		}
	}
	var missing []string
	for _, sym := range libechRequiredSymbols {
		if !got[sym] {
			missing = append(missing, sym)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Fatalf("libech/main.go missing required exported symbols: %v", missing)
	}
}
