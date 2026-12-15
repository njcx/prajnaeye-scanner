package scanner

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Session is a single scan run's on-disk workspace.
type Session struct {
	ID  string
	Dir string
	Cwd string
}

// newSession creates a scan directory. outDir defaults to
// <cwd>/.prajnaeye/scans. The ID is generated from a timestamp and random
// hex only, so it can never carry path-escape characters.
func newSession(outDir string) (*Session, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	if outDir == "" {
		outDir = filepath.Join(cwd, ".prajnaeye", "scans")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	var suffix [2]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return nil, err
	}
	id := fmt.Sprintf("scan-%s-%s", time.Now().Format("20060102-150405"), hex.EncodeToString(suffix[:]))
	dir := filepath.Join(outDir, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &Session{ID: id, Dir: dir, Cwd: cwd}, nil
}

// Path joins a file name into the scan directory.
func (s *Session) Path(name string) string { return filepath.Join(s.Dir, name) }
