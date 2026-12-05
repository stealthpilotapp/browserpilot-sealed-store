// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func write(t *testing.T, root, file, text string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(file))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestManifestOfATree(t *testing.T) {
	root := t.TempDir()
	write(t, root, "hooks.patch", "patch")
	write(t, root, "hooks-27.0.patch", "old patch")
	write(t, root, "files/Source/A.cpp", "a")
	write(t, root, "core/B.cpp", "b")
	write(t, root, "seal/Seal.h", "s")
	m, err := compute(root, "27.3")
	if err != nil {
		t.Fatal(err)
	}
	if m.Hooks.File != "hooks.patch" {
		t.Fatalf("a recipe without its own patch takes hooks.patch, got %s", m.Hooks.File)
	}
	if old, _ := compute(root, "27.0"); old.Hooks.File != "hooks-27.0.patch" {
		t.Fatalf("a recipe with its own patch takes it, got %s", old.Hooks.File)
	}
	keys := []string{}
	for k := range m.Files {
		keys = append(keys, k)
	}
	want := map[string]bool{"Source/A.cpp": true, "core/B.cpp": true, "seal/Seal.h": true}
	if len(keys) != len(want) {
		t.Fatalf("files: %v", keys)
	}
	for _, k := range keys {
		if !want[k] {
			t.Fatalf("unexpected key %s", k)
		}
	}
	// The core hash binds names as well as contents.
	before := m.Core
	write(t, root, "core/C.cpp", "")
	after, _ := compute(root, "27.3")
	if after.Core == before {
		t.Fatal("an added empty core file must change the core hash")
	}
}

func TestDifferencesNameEachFile(t *testing.T) {
	ours := manifest{Hooks: hooks{"hooks.patch", "1"}, Core: "c", Files: map[string]string{"a": "1", "b": "2"}}
	theirs := manifest{Hooks: hooks{"hooks.patch", "1"}, Core: "c", Files: map[string]string{"a": "1", "b": "3", "c": "4"}}
	got := differences(ours, theirs)
	want := []string{"b: differs", "c: only in the engine"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if len(differences(ours, ours)) != 0 {
		t.Fatal("a manifest equals itself")
	}
}

func TestReadsAManifestFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "LAYER_MANIFEST.json")
	write(t, filepath.Dir(file), "LAYER_MANIFEST.json", `{"name":"sealed","hooks":{"file":"hooks.patch","sha256":"1"},"files":{"a":"2"},"core":"3"}`)
	m, err := readManifest(file)
	if err != nil || m.Core != "3" || m.Files["a"] != "2" || m.Hooks.File != "hooks.patch" {
		t.Fatalf("got %+v, %v", m, err)
	}
}

func TestVersionLine(t *testing.T) {
	if got := versionLine(manifest{Version: "1.2.3"}, manifest{Version: "1.2.3"}); !strings.Contains(got, "agree") {
		t.Fatalf("same versions: %s", got)
	}
	got := versionLine(manifest{Version: "1.2.3"}, manifest{Version: "1.2.0"})
	if !strings.Contains(got, "differs") || !strings.Contains(got, "1.2.0") || !strings.Contains(got, "1.2.3") {
		t.Fatalf("different versions: %s", got)
	}
	if got := versionLine(manifest{Version: "1.2.3"}, manifest{}); !strings.Contains(got, "none recorded") {
		t.Fatalf("no version in the engine: %s", got)
	}
}

func TestDifferencesSkipTheSeal(t *testing.T) {
	ours := manifest{Files: map[string]string{"seal/SealStub.cpp": "1", "a": "1"}}
	theirs := manifest{Files: map[string]string{"seal/Seal.cpp": "2", "a": "1"}}
	if found := differences(ours, theirs); len(found) != 0 {
		t.Fatalf("the seal must not be compared: %v", found)
	}
}
