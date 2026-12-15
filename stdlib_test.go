package impersonate_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRootPackageUsesStdlibOnly guards the core security and portability
// boundary: root impersonate production files must import only the Go standard
// library (no go.laravel.com or third-party dependencies), keeping GOARCH=386
// builds clean.
func TestRootPackageUsesStdlibOnly(t *testing.T) {
	t.Parallel()
	assertStdlibOnly(t, ".", nil)
}

// TestImpersonateTestUsesStdlibAndCoreOnly guards that impersonatetest imports
// only the Go standard library and the root impersonate package.
func TestImpersonateTestUsesStdlibAndCoreOnly(t *testing.T) {
	t.Parallel()
	assertStdlibOnly(t, "impersonatetest", map[string]bool{
		"github.com/bowerbird-si/laravel-go-impersonate": true,
	})
}

func assertStdlibOnly(t *testing.T, dir string, allowed map[string]bool) {
	t.Helper()

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		path := filepath.Join(dir, name)
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		checked++
		for _, imp := range file.Imports {
			importPath := strings.Trim(imp.Path.Value, `"`)
			if allowed[importPath] {
				continue
			}
			firstSeg, _, _ := strings.Cut(importPath, "/")
			if strings.Contains(firstSeg, ".") {
				t.Errorf("%s imports disallowed package %q; must stay stdlib-only", path, importPath)
			}
		}
	}
	if checked == 0 {
		t.Fatalf("expected at least one Go source file in %s", dir)
	}
}
