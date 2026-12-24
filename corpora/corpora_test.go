// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 go-ape authors and contributors

package corpora_test

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JairusSW/go-ape/ape"
	"github.com/JairusSW/go-ape/builder"
)

func discoverPrograms(t *testing.T, root string) []string {
	t.Helper()
	var filter *regexp.Regexp
	if pat := os.Getenv("CORPORA_FILTER"); pat != "" {
		re, err := regexp.Compile(pat)
		if err != nil {
			t.Fatalf("invalid CORPORA_FILTER %q: %v", pat, err)
		}
		filter = re
	}

	var progs []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Name() != "main.go" {
			return nil
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if filter != nil && !filter.MatchString(rel) {
			return nil
		}
		progs = append(progs, rel)
		return nil
	})
	if err != nil {
		t.Fatalf("walk corpora: %v", err)
	}
	sort.Strings(progs)
	if shard := os.Getenv("CORPORA_SHARD"); shard != "" {
		parts := strings.Split(shard, "/")
		if len(parts) != 2 {
			t.Fatalf("invalid CORPORA_SHARD %q (expected K/N, e.g. 1/2)", shard)
		}
		idx, err1 := strconv.Atoi(parts[0])
		total, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || total < 1 || idx < 1 || idx > total {
			t.Fatalf("invalid CORPORA_SHARD %q (expected 1 <= K <= N)", shard)
		}
		sharded := make([]string, 0, len(progs)/total+1)
		for i, p := range progs {
			if i%total == idx-1 {
				sharded = append(sharded, p)
			}
		}
		progs = sharded
	}
	return progs
}

func TestCorporaAPE(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not found")
	}

	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	progs := discoverPrograms(t, root)
	if len(progs) == 0 {
		t.Fatal("no corpus programs discovered")
	}

	targetSpec := os.Getenv("CORPORA_TARGETS")
	if targetSpec == "" {
		if runtime.GOOS == "windows" {
			targetSpec = "windows/" + runtime.GOARCH + ",linux/amd64"
		} else {
			targetSpec = "windows/amd64," + runtime.GOOS + "/" + runtime.GOARCH
		}
	}
	sel, err := builder.ResolveTargets("", "", targetSpec)
	if err != nil {
		t.Fatalf("resolve targets %q: %v", targetSpec, err)
	}

	comp, err := ape.ParseCompression(os.Getenv("CORPORA_COMPRESS"))
	if err != nil {
		t.Fatalf("parse CORPORA_COMPRESS: %v", err)
	}

	jobs := runtime.NumCPU()
	if envJ := os.Getenv("CORPORA_JOBS"); envJ != "" {
		if n, err := strconv.Atoi(envJ); err == nil && n > 0 {
			jobs = n
		}
	}
	if jobs < 1 {
		jobs = 1
	}

	workDir := t.TempDir()
	cacheDir := filepath.Join(workDir, "go-ape-cache")
	if runtime.GOOS != "windows" {
		if _, err := ape.InstallHostLoader(cacheDir); err != nil {
			t.Logf("note: InstallHostLoader: %v", err)
		}
	}
	runEnv := append(os.Environ(), "GOAPE_CACHE_DIR="+cacheDir)

	start := time.Now()
	sem := make(chan struct{}, jobs)
	var wg sync.WaitGroup
	var passed atomic.Int32

	type failure struct {
		prog string
		msg  string
	}
	var failMu sync.Mutex
	var failures []failure

	for _, rel := range progs {
		wg.Add(1)
		go func(prog string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			outName := strings.ReplaceAll(prog, "/", "__") + ".com"
			outPath := filepath.Join(workDir, outName)

			_, err := builder.Build(context.Background(), builder.Options{
				Dir:         root,
				Packages:    []string{"./" + prog},
				Output:      outPath,
				Targets:     sel.Targets,
				Concurrency: 1, // parallelize across programs instead of inside each build
				Env:         []string{"GOWORK=off"},
				PackOptions: ape.Options{
					Compression: comp,
					BIOS:        sel.BIOS,
				},
			})
			if err != nil {
				failMu.Lock()
				failures = append(failures, failure{prog: prog, msg: "build: " + err.Error()})
				failMu.Unlock()
				return
			}

			if _, err := ape.Verify(outPath); err != nil {
				failMu.Lock()
				failures = append(failures, failure{prog: prog, msg: "verify: " + err.Error()})
				failMu.Unlock()
				return
			}

			var cmd *exec.Cmd
			if runtime.GOOS == "windows" {
				cmd = exec.Command(outPath)
			} else {
				cmd = exec.Command("/bin/sh", outPath)
			}
			cmd.Env = runEnv
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				failMu.Lock()
				failures = append(failures, failure{
					prog: prog,
					msg:  "run: " + err.Error() + " stdout=" + stdout.String() + " stderr=" + stderr.String(),
				})
				failMu.Unlock()
				return
			}

			want := "OK: " + prog
			if got := strings.TrimSpace(stdout.String()); got != want {
				failMu.Lock()
				failures = append(failures, failure{
					prog: prog,
					msg:  "stdout=" + got + ", want=" + want,
				})
				failMu.Unlock()
				return
			}

			passed.Add(1)
			_ = os.Remove(outPath)
		}(rel)
	}
	wg.Wait()

	elapsed := time.Since(start)
	shardInfo := ""
	if s := os.Getenv("CORPORA_SHARD"); s != "" {
		shardInfo = " shard=" + s
	}
	t.Logf("corpora: %d/%d APE programs built, verified, and executed cleanly in %s (targets=%s comp=%s jobs=%d%s)",
		passed.Load(), len(progs), elapsed.Round(time.Millisecond), targetSpec, comp, jobs, shardInfo)

	if len(failures) > 0 {
		sort.Slice(failures, func(i, j int) bool { return failures[i].prog < failures[j].prog })
		for _, f := range failures {
			t.Errorf("%s: %s", f.prog, f.msg)
		}
	}
}
