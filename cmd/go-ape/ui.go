// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package main

import (
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

func isTTY(f *os.File) bool {
	if f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func useColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("CLICOLOR") == "0" || os.Getenv("TERM") == "dumb" {
		return false
	}
	if os.Getenv("CLICOLOR_FORCE") == "1" || os.Getenv("FORCE_COLOR") == "1" {
		return true
	}
	f, ok := w.(*os.File)
	return ok && isTTY(f)
}

type uiStyle struct {
	color bool
}

func newUI(w io.Writer) uiStyle {
	return uiStyle{color: useColor(w)}
}

func (u uiStyle) wrap(code, s string) string {
	if !u.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (u uiStyle) bold(s string) string    { return u.wrap("1", s) }
func (u uiStyle) dim(s string) string     { return u.wrap("2", s) }
func (u uiStyle) red(s string) string     { return u.wrap("1;31", s) }
func (u uiStyle) green(s string) string   { return u.wrap("32", s) }
func (u uiStyle) yellow(s string) string  { return u.wrap("33", s) }
func (u uiStyle) cyan(s string) string    { return u.wrap("36", s) }
func (u uiStyle) magenta(s string) string { return u.wrap("35", s) }
func (u uiStyle) boldCyan(s string) string {
	return u.wrap("1;36", s)
}
func (u uiStyle) boldGreen(s string) string {
	return u.wrap("1;32", s)
}
func (u uiStyle) boldMagenta(s string) string {
	return u.wrap("1;35", s)
}

// spinner renders a lightweight single-line progress indicator on interactive TTYs
// and is a complete no-op when stderr is piped, redirected, or NO_COLOR is set.
type spinner struct {
	w      *os.File
	active bool
	msg    string
	stopCh chan struct{}
	doneCh chan struct{}
	once   sync.Once
}

func startSpinner(w *os.File, msg string, enabled bool) *spinner {
	s := &spinner{w: w, msg: msg}
	if !enabled || !isTTY(w) || os.Getenv("TERM") == "dumb" {
		return s
	}
	s.active = true
	s.stopCh = make(chan struct{})
	s.doneCh = make(chan struct{})
	ui := newUI(w)
	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	go func() {
		defer close(s.doneCh)
		t := time.NewTicker(80 * time.Millisecond)
		defer t.Stop()
		i := 0
		fmt.Fprintf(w, "\r%s %s", ui.cyan(frames[0]), ui.dim(msg))
		for {
			select {
			case <-s.stopCh:
				fmt.Fprintf(w, "\r\x1b[2K")
				return
			case <-t.C:
				i = (i + 1) % len(frames)
				fmt.Fprintf(w, "\r%s %s", ui.cyan(frames[i]), ui.dim(msg))
			}
		}
	}()
	return s
}

func (s *spinner) Stop() {
	if !s.active {
		return
	}
	s.once.Do(func() {
		close(s.stopCh)
		<-s.doneCh
	})
}
