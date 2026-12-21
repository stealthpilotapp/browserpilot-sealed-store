// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A folder the store writes itself: sealed files by their magic, and the short list of files that stay readable.
func write(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func findings(entries []file) []string {
	var out []string
	for _, entry := range entries {
		if entry.runLen >= openRunLength || (entry.kind == "" && !entry.open) {
			out = append(out, entry.path)
		}
	}
	return out
}

func TestAStoreAndItsListedFilesAreClean(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Cookies.bpjar", "BPCJ1\x00\x01ciphertext")
	write(t, root, "store.bppass", "BPST1\x00\x01passport")
	write(t, root, "IndexedDB/a.sqlite3", "BPDB1\x00\x02pages")
	write(t, root, "IndexedDB/a.sqlite3-shm", "plain")
	write(t, root, "Downloads/scan.pdf", "plain")
	write(t, root, "Extensions/x/manifest.json", "plain")
	write(t, root, "Extensions/Storage/x/LocalStorage.db", "BPDB1\x00\x02pages")
	write(t, root, "Extensions/Storage/x/LocalStorage.db-wal", "frames")
	write(t, root, "Extensions/Storage/x/State.plist", "plain")
	write(t, root, "secrets.json", "ciphertext of the app's vault")
	write(t, root, "environment.json", "plain")
	write(t, root, "sites.json", "plain")
	write(t, root, "visits.jsonl", "plain")
	write(t, root, "bpvfs-1234.json", "plain")
	write(t, root, "bpvfs-1234.json.tmp", "plain")
	write(t, root, "bp-staging/.bpfolders", "")
	write(t, root, "bp-staging/p-abc/.bplock", "")

	entries, err := scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := findings(entries); len(got) != 0 {
		t.Fatalf("a store with only listed files reported findings: %v", got)
	}
}

func TestAPlainFileTheListDoesNotNameIsAFinding(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Cookies.bpjar", "BPCJ1\x00\x01ciphertext")
	write(t, root, "notes.txt", "what the person typed")

	entries, err := scan(root)
	if err != nil {
		t.Fatal(err)
	}
	got := findings(entries)
	if len(got) != 1 || got[0] != "notes.txt" {
		t.Fatalf("a plain file outside the list is one finding, got %v", got)
	}
}

func TestReadableBytesInsideASealedFileAreAFinding(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Forged.bpjar", "BPCJ1"+strings.Repeat("readable", 8))

	entries, err := scan(root)
	if err != nil {
		t.Fatal(err)
	}
	got := findings(entries)
	if len(got) != 1 || got[0] != "Forged.bpjar" {
		t.Fatalf("a sealed file holding a long readable run is one finding, got %v", got)
	}
}

func TestAnEmptyOrShortFileIsNotOfTheStore(t *testing.T) {
	root := t.TempDir()
	write(t, root, "empty", "")
	write(t, root, "short", "BP")

	entries, err := scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("two files, got %d", len(entries))
	}
	for _, entry := range entries {
		if entry.kind != "" {
			t.Fatalf("%s was taken for a sealed file", entry.path)
		}
	}
}

func TestALogBesideAStoreDatabaseIsTheStoresAndBesideAPlainOneIsAFinding(t *testing.T) {
	root := t.TempDir()
	write(t, root, "IndexedDB/a.sqlite3", "BPDB1\x00\x01pages")
	write(t, root, "IndexedDB/a.sqlite3-wal", "\x37\x7f\x06\x82frames")
	write(t, root, "plain.sqlite3", "SQLite format 3\x00")
	write(t, root, "plain.sqlite3-wal", "\x37\x7f\x06\x82frames")
	entries, err := scan(root)
	if err != nil {
		t.Fatal(err)
	}
	got := findings(entries)
	if len(got) != 2 || got[0] != "plain.sqlite3" || got[1] != "plain.sqlite3-wal" {
		t.Fatalf("findings: %v", got)
	}
}

func TestTheReadableListIsAnchoredAtTheTop(t *testing.T) {
	root := t.TempDir()
	write(t, root, "Origins/a/b/Downloads/x.txt", "plain")
	write(t, root, "Origins/a/b/environment.json", "plain")
	entries, err := scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := findings(entries); len(got) != 2 {
		t.Fatalf("a listed name below the top is not listed: %v", got)
	}
}
