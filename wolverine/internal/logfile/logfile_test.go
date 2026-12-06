package logfile

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Rotate saves the file under a timestamped name and starts a new one.
func TestRotate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.json")
	f, err := Open(path, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Write([]byte("one\n"))
	suffix := Suffix(time.Date(2026, 12, 6, 15, 30, 0, 0, time.Local))
	if suffix != ".20261206-153000" {
		t.Errorf("suffix %s", suffix)
	}
	name, err := f.Rotate(suffix)
	if err != nil || name != path+suffix {
		t.Fatalf("rotate: %q %v", name, err)
	}
	f.Write([]byte("two\n"))
	if read(t, path+suffix) != "one\n" || read(t, path) != "two\n" {
		t.Errorf("saved %q, current %q", read(t, path+suffix), read(t, path))
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %o", fi.Mode().Perm())
	}

	// The same second again: another name.
	if name, err := f.Rotate(suffix); err != nil || name != path+suffix+"-2" {
		t.Errorf("second rotation: %q %v", name, err)
	}
	// An empty file is not saved.
	if name, err := f.Rotate(suffix); err != nil || name != "" {
		t.Errorf("empty file: %q %v", name, err)
	}
}

// After logrotate renamed the file, Rotate only reopens it.
func TestRotateAfterLogrotate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "alerts.json")
	f, err := Open(path, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Write([]byte("one\n"))
	os.Rename(path, path+".1")
	f.Write([]byte("two\n")) // still in the renamed file
	if name, err := f.Rotate(".x"); err != nil || name != "" {
		t.Fatalf("rotate: %q %v", name, err)
	}
	f.Write([]byte("three\n"))
	if read(t, path+".1") != "one\ntwo\n" || read(t, path) != "three\n" {
		t.Errorf("old %q, new %q", read(t, path+".1"), read(t, path))
	}
	if _, err := os.Stat(path + ".x"); err == nil {
		t.Error("saved again")
	}
}

func TestSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x")
	if name, err := Save(path, ".s"); name != "" || err != nil {
		t.Errorf("missing file: %q %v", name, err)
	}
}
