// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: BSD-2-Clause

// layer-manifest: does an engine package hold the code of this repository?
//
//	layer-manifest <recipe>           print the hashes this checkout gives for a WebKit recipe
//	layer-manifest <recipe> <file>    compare them with an engine's; non-zero on a difference
//
// <file> is an engine's WebKit binary (WebKit.framework/Versions/A/WebKit) or the LAYER_MANIFEST.json beside it. The
// build stamps the manifest into the binary's __TEXT,__bp_layer section, which the code signature covers, so the binary
// is the copy to trust; the JSON file is the same record, unsigned. The manifest holds the SHA-256 of each file of the
// layer the engine was built with, of the patch for its recipe, and of the core as a whole. The same numbers computed
// from a tag of this repository either match or name the file that differs. This compares source, not bytes of the binary: the WebKit build
// itself is not reproducible bit for bit.
package main

import (
	"bytes"
	"crypto/sha256"
	"debug/macho"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type hooks struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

type manifest struct {
	Version string            `json:"version,omitempty"`
	Hooks   hooks             `json:"hooks"`
	Files   map[string]string `json:"files"`
	Core    string            `json:"core"`
}

// filesUnder lists every file under dir by its slash path relative to dir, sorted as strings.
func filesUnder(dir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(dir, func(at string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, at)
		files = append(files, filepath.ToSlash(rel))
		return err
	})
	sort.Strings(files)
	return files, err
}

func fileHash(path string) (string, error) {
	data, err := os.ReadFile(path)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), err
}

// coreHash covers the core's paths and contents in path order, each file as "path\nlength\n" then its bytes, so
// moving or renaming a file changes it as much as editing one.
func coreHash(root string) (string, error) {
	core := filepath.Join(root, "core")
	files, err := filesUnder(core)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, file := range files {
		data, err := os.ReadFile(filepath.Join(core, filepath.FromSlash(file)))
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%s\n%d\n", file, len(data))
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func compute(root, recipe string) (manifest, error) {
	m := manifest{Files: map[string]string{}}
	patch := "hooks-" + recipe + ".patch"
	if _, err := os.Stat(filepath.Join(root, patch)); err != nil {
		patch = "hooks.patch"
	}
	sum, err := fileHash(filepath.Join(root, patch))
	if err != nil {
		return m, err
	}
	m.Hooks = hooks{File: patch, SHA256: sum}
	for _, dir := range []string{"files", "core", "seal"} {
		files, err := filesUnder(filepath.Join(root, dir))
		if err != nil {
			return m, err
		}
		for _, file := range files {
			key := file
			if dir != "files" {
				key = dir + "/" + file
			}
			if m.Files[key], err = fileHash(filepath.Join(root, dir, filepath.FromSlash(file))); err != nil {
				return m, err
			}
		}
	}
	m.Core, err = coreHash(root)
	return m, err
}

// versionLine says which layer version each side records and whether they are the same. A checkout of another tag
// differs in files only by being another version, so this is printed before the files are compared.
func versionLine(ours, theirs manifest) string {
	here, there := ours.Version, theirs.Version
	if there == "" {
		there = "none recorded"
	}
	if here == there {
		return "layer version " + here + ": the engine and this checkout agree"
	}
	return "layer version differs: the engine records " + there + ", this checkout is " + here + " (check out the tag v" + there + ")"
}

// differences names every way two manifests disagree, in a stable order. The seal is not compared: this checkout
// holds the public stub, and a release links the closed seal.
func differences(ours, theirs manifest) []string {
	var out []string
	if ours.Hooks != theirs.Hooks {
		out = append(out, fmt.Sprintf("patch: here %s %s, engine %s %s", ours.Hooks.File, ours.Hooks.SHA256, theirs.Hooks.File, theirs.Hooks.SHA256))
	}
	if ours.Core != theirs.Core {
		out = append(out, "core: here "+ours.Core+", engine "+theirs.Core)
	}
	names := map[string]bool{}
	for name := range ours.Files {
		names[name] = true
	}
	for name := range theirs.Files {
		names[name] = true
	}
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	for _, name := range sorted {
		if strings.HasPrefix(name, "seal/") {
			continue
		}
		switch here, there := ours.Files[name], theirs.Files[name]; {
		case here == "":
			out = append(out, name+": only in the engine")
		case there == "":
			out = append(out, name+": only here")
		case here != there:
			out = append(out, name+": differs")
		}
	}
	return out
}

// readManifest takes the stamp out of a Mach-O WebKit binary, or reads a LAYER_MANIFEST.json as it is.
func readManifest(file string) (manifest, error) {
	var m manifest
	data, err := os.ReadFile(file)
	if err != nil {
		return m, err
	}
	if image, machoErr := macho.Open(file); machoErr == nil {
		defer image.Close()
		section := image.Section("__bp_layer")
		if section == nil || section.Seg != "__TEXT" {
			return m, fmt.Errorf("%s carries no __TEXT,__bp_layer: it was not built with this layer", file)
		}
		if data, err = section.Data(); err != nil {
			return m, err
		}
		data = bytes.TrimRight(data, "\x00")
	} else if fat, fatErr := macho.OpenFat(file); fatErr == nil {
		fat.Close()
		return m, fmt.Errorf("%s is a universal binary: give the slice of this Mac's architecture (lipo -thin)", file)
	}
	err = json.Unmarshal(data, &m)
	return m, err
}

func layerVersion(root string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, "layer.json"))
	if err != nil {
		return "", err
	}
	var layer struct {
		Version string `json:"version"`
	}
	err = json.Unmarshal(data, &layer)
	return layer.Version, err
}

// repositoryRoot is the nearest folder at or above the working one that holds layer.json.
func repositoryRoot() (string, error) {
	dir, err := os.Getwd()
	for err == nil {
		if _, statErr := os.Stat(filepath.Join(dir, "layer.json")); statErr == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("no layer.json at or above the working folder")
		}
		dir = parent
	}
	return "", err
}

func main() {
	if len(os.Args) < 2 || len(os.Args) > 3 {
		fmt.Fprintln(os.Stderr, "usage: layer-manifest <recipe> [LAYER_MANIFEST.json]")
		os.Exit(2)
	}
	root, err := repositoryRoot()
	var ours manifest
	if err == nil {
		ours, err = compute(root, os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if len(os.Args) == 2 {
		out, _ := json.MarshalIndent(ours, "", "  ")
		fmt.Println(string(out))
		return
	}
	theirs, err := readManifest(os.Args[2])
	if err == nil {
		ours.Version, err = layerVersion(root)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	fmt.Println(versionLine(ours, theirs))
	if found := differences(ours, theirs); len(found) > 0 {
		for _, line := range found {
			fmt.Println(line)
		}
		os.Exit(1)
	}
	fmt.Printf("the engine holds this code: the files, the core and %s match (the seal is not compared)\n", ours.Hooks.File)
}
