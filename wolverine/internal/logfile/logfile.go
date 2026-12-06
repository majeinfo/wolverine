// Package logfile writes to a log file that can be rotated while wolverine
// runs: by wolverine itself on SIGUSR1 (the file is saved under a
// timestamped name), or by logrotate (wolverine then only reopens it).
package logfile

import (
	"fmt"
	"io/fs"
	"os"
	"sync"
	"time"
)

// Suffix returns the suffix of a file saved at t: .20261206-153000.
func Suffix(t time.Time) string { return t.Format(".20060102-150405") }

// Save renames path to path+suffix, or to path+suffix+"-2"... if that name
// is taken, and returns the new name. A missing or empty file is not saved
// ("" is returned): there is nothing to keep.
func Save(path, suffix string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	if fi.Size() == 0 {
		return "", nil
	}
	name := path + suffix
	for i := 2; ; i++ {
		if _, err := os.Lstat(name); os.IsNotExist(err) {
			break
		}
		name = fmt.Sprintf("%s%s-%d", path, suffix, i)
	}
	if err := os.Rename(path, name); err != nil {
		return "", err
	}
	return name, nil
}

// File is a file opened for appending, safe for concurrent writes, that
// Rotate saves and reopens.
type File struct {
	path string
	perm fs.FileMode
	mu   sync.Mutex
	f    *os.File
}

// Open opens path for appending, creating it with perm if needed.
func Open(path string, perm fs.FileMode) (*File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, perm)
	if err != nil {
		return nil, err
	}
	return &File{path: path, perm: perm, f: f}, nil
}

func (l *File) Path() string { return l.path }

func (l *File) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Write(p)
}

// Rotate saves the file under path+suffix and starts a new one, unless it
// was already moved (by logrotate): then it only reopens path. It returns
// the name the file was saved under ("" if not saved by Rotate).
func (l *File) Rotate(suffix string) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	saved := ""
	open, err := l.f.Stat()
	if err != nil {
		return "", err
	}
	if cur, err := os.Stat(l.path); err == nil && os.SameFile(open, cur) {
		// Still at its place: save it.
		if saved, err = Save(l.path, suffix); err != nil {
			return "", err
		}
		if saved == "" {
			return "", nil // empty: kept as it is
		}
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, l.perm)
	if err != nil {
		return saved, err // keep writing to the old file
	}
	l.f.Close()
	l.f = f
	return saved, nil
}

func (l *File) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}
