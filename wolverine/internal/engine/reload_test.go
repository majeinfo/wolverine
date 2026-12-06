package engine

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wolverine/internal/config"
)

// A reload continues where the engine stopped, without a state file: the
// lines are not read again, the events counted by a rule that did not
// change still count, and the counters and alerts are kept.
func TestReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secure")
	line := "Failed password for root from 192.0.2.1\n"
	os.WriteFile(path, []byte(line+line+"Failed password for root from 192.0.2.2\n"), 0o644)
	src := logfile(path)
	src.Regexp = `^Failed password for (?P<username>\S+) from (?P<source_ip>\S+)$`
	brute := config.Rule{ID: "brute", Type: "threshold", GroupBy: "SourceIP", Count: 3, Window: time.Hour}
	cfg := &config.Config{Sources: []config.Source{src}, Rules: []config.Rule{brute,
		{ID: "once", Type: "threshold", GroupBy: "SourceIP", Count: 1, Window: time.Hour, Suppress: time.Hour}}}
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	eng.Alerts = &out
	if err := eng.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), "\n"); n != 2 { // "once" for both addresses
		t.Fatalf("first run: %d alerts:\n%s", n, out.String())
	}
	eng.Handoff()

	// The third failure of 192.0.2.1, after the reload, which adds a rule.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(line)
	f.Close()
	cfg2 := &config.Config{Sources: cfg.Sources, Rules: []config.Rule{brute,
		{ID: "each", Type: "simple", Match: config.Match{MatchIf: `username == "root"`}}}}
	if err := Check(cfg2); err != nil {
		t.Fatal(err)
	}
	next, err := Reload(cfg2, eng)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	next.Alerts = &out
	if err := next.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Only the new line is read: brute reaches 3 (2 counted before the
	// reload), each sees it once.
	got := out.String()
	if strings.Count(got, "\n") != 2 || !strings.Contains(got, `"RuleID":"brute"`) || !strings.Contains(got, `"RuleID":"each"`) {
		t.Errorf("after the reload:\n%s", got)
	}
	tot := next.Stats().Total()
	if tot.Totals.Lines != 4 || tot.Totals.Alerts != 4 || tot.Rules["once"] == nil || tot.Rules["each"].Alerts != 1 {
		t.Errorf("counters: %+v", tot.Totals)
	}
	if !next.Info().Started.Equal(eng.Info().Started) {
		t.Error("the start time changed")
	}
	if n := len(next.AlertRecords()); n != 4 {
		t.Errorf("%d alerts kept, want 4", n)
	}
	if next.persist {
		t.Error("no state file: nothing written")
	}
}

// Check tells whether a configuration is valid, without reading nor
// creating its state file.
func TestCheck(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{Sources: []config.Source{logfile(filepath.Join(dir, "log"))}, StateFile: filepath.Join(dir, "state.json"),
		Rules: []config.Rule{{ID: "r", Type: "threshold", GroupBy: "SourceIP", Count: 3, Window: time.Hour}}}
	if err := Check(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg.StateFile); !os.IsNotExist(err) {
		t.Errorf("state file touched: %v", err)
	}
	cfg.Rules[0].Count = 0
	if err := Check(cfg); err == nil || !strings.Contains(err.Error(), "count") {
		t.Errorf("invalid rule: %v", err)
	}
}

// With a state file, a reload that changes state_file writes the state to
// the new file.
func TestReloadStateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "log")
	os.WriteFile(path, []byte("one\n"), 0o644)
	cfg := &config.Config{Sources: []config.Source{logfile(path)}, StateFile: filepath.Join(dir, "a.json")}
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	eng.Run(context.Background())
	eng.Handoff()
	cfg2 := &config.Config{Sources: cfg.Sources, StateFile: filepath.Join(dir, "b.json")}
	next, err := Reload(cfg2, eng)
	if err != nil {
		t.Fatal(err)
	}
	var events bytes.Buffer
	next.Events = &events
	next.Run(context.Background())
	if events.Len() != 0 {
		t.Errorf("read again: %s", events.String())
	}
	if b, err := os.ReadFile(cfg2.StateFile); err != nil || !strings.Contains(string(b), `"messages"`) {
		t.Errorf("new state file: %s %v", b, err)
	}
}
