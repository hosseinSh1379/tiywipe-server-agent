package isolation

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, _ := os.Getwd()
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

// Anything that would let the agent open an outbound connection or name a remote host.
var forbiddenCalls = map[string][]string{
	"net/http":   {"Get", "Head", "Post", "PostForm", "NewRequest", "NewRequestWithContext", "Client", "DefaultClient", "DefaultTransport", "Transport"},
	"net":        {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "Dialer", "LookupHost", "LookupIP", "LookupAddr", "ResolveTCPAddr", "ResolveUDPAddr"},
	"crypto/tls": {"Dial", "DialWithDialer", "Dialer", "Client"},
	"net/smtp":   {"Dial", "SendMail"},
}

var forbiddenImports = []string{"net/rpc", "net/smtp", "net/http/httptrace", "golang.org/x/net/websocket"}

func TestNoOutboundNetworkCodeInTheAgent(t *testing.T) {
	root := moduleRoot(t)
	fset := token.NewFileSet()
	checked := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "vendor" || d.Name() == "dist" || strings.HasPrefix(d.Name(), ".")) {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		checked++
		alias := map[string]string{} // local name → import path
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			for _, bad := range forbiddenImports {
				if path == bad {
					t.Errorf("%s imports %s", rel(root, p), path)
				}
			}
			name := filepath.Base(path)
			if imp.Name != nil {
				name = imp.Name.Name
			}
			alias[name] = path
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok {
					for _, sel := range forbiddenCalls[alias[id.Name]] {
						if x.Sel.Name == sel {
							t.Errorf("%s: %s.%s could open an outbound connection", fset.Position(x.Pos()), alias[id.Name], sel)
						}
					}
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING {
					s := strings.ToLower(x.Value)
					if strings.Contains(s, "http://") || strings.Contains(s, "https://") || strings.Contains(s, "tidywipe.online") ||
						strings.Contains(s, "tidywipe.com") || strings.Contains(s, "api.tidywipe") {
						t.Errorf("%s: remote URL or TidyWipe host in a string literal: %s", fset.Position(x.Pos()), x.Value)
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 20 {
		t.Fatalf("only %d source files checked; the walk is broken", checked)
	}
}

// Installer, packaging and configuration templates must not point the agent (or the owner) at a TidyWipe service.
func TestNoTidyWipeHostsInShippedFiles(t *testing.T) {
	root := moduleRoot(t)
	for _, dir := range []string{"internal/install", "packaging"} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(p, "_test.go") || strings.HasSuffix(p, ".md") {
				return nil
			}
			data, _ := os.ReadFile(p)
			s := strings.ToLower(string(data))
			for _, host := range []string{"tidywipe.online", "tidywipe.com", "api.tidywipe"} {
				if strings.Contains(s, host) {
					t.Errorf("%s mentions %s", rel(root, p), host)
				}
			}
			return nil
		})
	}
}

func rel(root, p string) string {
	r, _ := filepath.Rel(root, p)
	return r
}
