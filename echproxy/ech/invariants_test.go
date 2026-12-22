package cloudflare_ech

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestSNIChannelNeverUsesHTTP3OrQuicGo guards that the SNI transport path stays
// free of HTTP/3 and quic-go; HTTP/3 is only allowed through the ECH channel.
func TestSNIChannelNeverUsesHTTP3OrQuicGo(t *testing.T) {
	for _, name := range []string{"sni_dial.go", "sni_resolve.go", "sni_route.go"} {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imp := range file.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			lower := strings.ToLower(p)
			if strings.Contains(lower, "quic-go") || strings.Contains(lower, "http3") {
				t.Errorf("%s imports forbidden HTTP/3 package %q", name, p)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			lower := strings.ToLower(id.Name)
			if strings.Contains(lower, "doechhttp3") || strings.Contains(lower, "http3") {
				t.Errorf("%s references forbidden HTTP/3 identifier %q", name, id.Name)
			}
			return true
		})
	}
}

// TestHTTP3StaysInECHTransport guards that the ECH transport keeps the doECHHTTP3 entry point.
func TestHTTP3StaysInECHTransport(t *testing.T) {
	src, err := os.ReadFile("transport.go")
	if err != nil {
		t.Fatalf("read transport.go: %v", err)
	}
	if !strings.Contains(string(src), "doECHHTTP3") {
		t.Fatal("transport.go must reference doECHHTTP3")
	}
}

// TestSNIResolveUsesResolveDefaultSiteHost guards that the SNI resolver resolves
// 4545810.xyz via ResolveDefaultSiteHost rather than DoH.
func TestSNIResolveUsesResolveDefaultSiteHost(t *testing.T) {
	src, err := os.ReadFile("sni_resolve.go")
	if err != nil {
		t.Fatalf("read sni_resolve.go: %v", err)
	}
	if !strings.Contains(string(src), "ResolveDefaultSiteHost") {
		t.Fatal("sni_resolve.go must resolve 4545810.xyz via ResolveDefaultSiteHost")
	}
}

// TestQuicGoIsDirectDependency guards that quic-go remains a direct go.mod dependency.
func TestQuicGoIsDirectDependency(t *testing.T) {
	src, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	re := regexp.MustCompile(`(?m)^[ \t]*github\.com/quic-go/quic-go[ \t]+v\S+[^\n]*$`)
	matches := re.FindAllString(string(src), -1)
	if len(matches) == 0 {
		t.Fatal("go.mod must require github.com/quic-go/quic-go directly")
	}
	if strings.Contains(matches[0], "// indirect") {
		t.Fatalf("github.com/quic-go/quic-go must be a direct dependency, got %q", matches[0])
	}
}

// TestRootBypassAssetPresent guards that the repo-root bypass.txt asset stays tracked.
func TestRootBypassAssetPresent(t *testing.T) {
	if _, err := os.Stat("../../bypass.txt"); err != nil {
		t.Fatalf("repo-root bypass.txt is required: %v", err)
	}
}