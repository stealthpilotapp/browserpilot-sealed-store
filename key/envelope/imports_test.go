// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package envelope

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The package depends on nothing but the standard library, so it builds on its
// own wherever it is copied. A standard library path has no dot in its first
// element.
func standardLibrary(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	return !strings.Contains(first, ".")
}

func TestImportsOnlyTheStandardLibrary(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no Go files")
	}
	fileSet := token.NewFileSet()
	for _, name := range files {
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parser.ParseFile(fileSet, name, source, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range parsed.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if !standardLibrary(path) {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
}

func TestTheImportRuleRefusesOtherModules(t *testing.T) {
	for path, want := range map[string]bool{
		"crypto/ed25519":                 true,
		"golang.org/x/crypto/curve25519": false,
		"example.com/private/thing":      false,
	} {
		if got := standardLibrary(path); got != want {
			t.Errorf("standardLibrary(%q) = %v, want %v", path, got, want)
		}
	}
}
