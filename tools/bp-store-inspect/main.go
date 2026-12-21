// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// bp-store-inspect: what a profile folder holds, without a key.
//
// It answers one question: is every file in this folder encrypted by the sealed store, or is it on the short published
// list of files that stay readable on purpose? Files of the store's own formats are named by their magic. Anything else
// is either on that list or a finding, and a finding makes the program exit non-zero.
//
// The tool needs no key, no server and no build of WebKit: a folder is all it takes. It is also the check a person can
// run on a copy of their own profile, which is why it knows nothing about our app beyond the format and the list.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// The store's file formats, by the five bytes every file of the store starts with. A file of the store is never
// written any other way, so a file that starts otherwise is either on the readable list or a finding.
var storeKinds = map[string]string{
	"BPDB1": "database",
	"BPTT1": "database tag table",
	"BPTJ1": "tag table journal",
	"BPTH1": "held tag table journal",
	"BPBL1": "immutable file",
	"BPOF1": "file of a site's own file system",
	"BPCJ1": "cookie jar",
	"BPWK1": "WebCrypto key",
	"BPPX1": "proxy description",
	"BPAF1": "app file",
	"BPHS1": "HSTS snapshot",
	"BPST1": "store state",
	"BPPS1": "store passport",
	"BPMF1": "store manifest",
}

// What stays readable on purpose, as SPEC.md §9 lists it, by its place from the profile folder's top: the person's
// downloads and extensions, the app's own records of what the profile did, and the store's own bookkeeping. The
// extensions' storage databases are the store's and start with its magic; WebKit's other files there are readable.
var (
	openFolders = []string{"Downloads/", "Extensions/", "Favicons/", "ContentRuleLists/", "DownloadThumbnails/"}
	openFiles   = []string{
		"environment.json", "sites.json", "visits.jsonl", "ban-review.json", "ban-review.json.damaged",
		"Bookmarks.plist", "PageZoom.plist", "TabSearchUsage.plist", "Preview.json", "Sleep.json",
		"local-network.json", "webrtc-journal.json", "manifest.json", "secrets.json", "store.lock", ".DS_Store",
		"bp-staging/.bpfolders",
	}
	// The store's per-process bookkeeping, at any depth: SQLite counters of a process and its lock of a staging folder.
	openPatterns = []*regexp.Regexp{
		regexp.MustCompile(`^bpvfs-[0-9]+\.json(\.tmp)?$`),
		regexp.MustCompile(`^\.bplock$`),
	}
)

// A run of printable bytes this long inside a file of the store's format would be a leak of the kind the format
// exists to prevent. Random ciphertext does not produce one.
const openRunLength = 32

type file struct {
	path   string
	kind   string // "" when the file is not of a store's format
	open   bool   // on the list of what stays readable
	runLen int    // longest printable run, for a file of the store's format
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: bp-store-inspect <profile folder>")
		os.Exit(2)
	}
	root, err := filepath.Abs(os.Args[1])
	if err != nil {
		fail("%v", err)
	}
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		fail("%s is not a folder", root)
	}
	files, err := scan(root)
	if err != nil {
		fail("%v", err)
	}

	width := 0
	for _, f := range files {
		if len(f.path) > width {
			width = len(f.path)
		}
	}
	counts := map[string]int{}
	for _, f := range files {
		var note string
		switch {
		case f.kind != "" && f.runLen >= openRunLength:
			note = fmt.Sprintf("store %s, but holds %d readable bytes in a row", f.kind, f.runLen)
			counts["store files with readable bytes"]++
		case f.kind != "":
			note = "store " + f.kind
			counts["store files"]++
		case f.open:
			note = "plain, listed"
			counts["plain and listed"]++
		default:
			note = "plain, NOT listed"
			counts["plain and NOT listed"]++
		}
		fmt.Printf("%-*s  %s\n", width, f.path, note)
	}

	order := []string{"store files", "store files with readable bytes", "plain and listed", "plain and NOT listed"}
	parts := make([]string, 0, len(order))
	for _, name := range order {
		if counts[name] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[name], name))
		}
	}
	fmt.Println()
	fmt.Println(strings.Join(parts, ", "))
	if counts["plain and NOT listed"] > 0 || counts["store files with readable bytes"] > 0 {
		os.Exit(1)
	}
}

// scan lists every file under root, in a stable order, with what the tool can tell about it without a key.
func scan(root string) ([]file, error) {
	var files []file
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		entry, err := inspect(path, filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		files = append(files, entry)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	return files, nil
}

// inspect reads as much of a file as the answer needs: its magic, and for a file of the store the longest run of
// printable bytes.
func inspect(path, rel string) (file, error) {
	out := file{path: rel}
	head, err := readHead(path)
	if err != nil {
		return out, err
	}
	out.kind = storeKinds[string(head)]
	if out.kind == "" && isStoreShape(head) {
		// A newer kind than this tool names is still the store's: refusing it would be wrong about the folder.
		out.kind = "file of a kind this tool does not name"
	}
	if out.kind == "" {
		// SQLite's write-ahead log and its index beside a database of the store: the log holds the same encrypted pages
		// with SQLite's frame headers, so it carries no magic of its own; the index holds page numbers only.
		for _, side := range []string{"-wal", "-shm"} {
			if base, ok := strings.CutSuffix(path, side); ok {
				if baseHead, err := readHead(base); err == nil && string(baseHead) == "BPDB1" {
					out.kind = map[string]string{"-wal": "database's write-ahead log", "-shm": "database's write-ahead log index"}[side]
				}
			}
		}
		if out.kind == "" {
			out.open = listed(rel)
			return out, nil
		}
	}
	handle, err := os.Open(path)
	if err != nil {
		return out, err
	}
	defer handle.Close()
	out.runLen, err = longestPrintableRun(handle)
	return out, err
}

// readHead returns the first five bytes of a file, fewer for a shorter one.
func readHead(path string) ([]byte, error) {
	handle, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	head := make([]byte, 5)
	read, err := io.ReadFull(handle, head)
	if err == io.ErrUnexpectedEOF || err == io.EOF {
		err = nil
	}
	return head[:read], err
}

// isStoreShape answers whether five bytes have the shape of the store's magics: "BP", two capitals and "1".
func isStoreShape(head []byte) bool {
	if len(head) != 5 || head[0] != 'B' || head[1] != 'P' || head[4] != '1' {
		return false
	}
	for _, b := range head[2:4] {
		if b < 'A' || b > 'Z' {
			return false
		}
	}
	return true
}

func listed(rel string) bool {
	for _, folder := range openFolders {
		if strings.HasPrefix(rel, folder) {
			return true
		}
	}
	for _, name := range openFiles {
		if rel == name {
			return true
		}
	}
	base := rel[strings.LastIndex(rel, "/")+1:]
	for _, pattern := range openPatterns {
		if pattern.MatchString(base) {
			return true
		}
	}
	return false
}

func longestPrintableRun(r io.Reader) (int, error) {
	buffer := make([]byte, 1<<20)
	longest, run := 0, 0
	for {
		read, err := r.Read(buffer)
		for _, b := range buffer[:read] {
			if b >= 0x20 && b < 0x7f {
				run++
				if run > longest {
					longest = run
				}
			} else {
				run = 0
			}
		}
		if err == io.EOF {
			return longest, nil
		}
		if err != nil {
			return longest, err
		}
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(2)
}
