package config

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
)

// Snapshot contains a validated configuration. Treat the config, including
// nested maps and slices, as immutable after publication.
type Snapshot struct {
	Config Config
	path   string
	digest [sha256.Size]byte
}

// ReadSnapshot always reads the file. Only reuse decoding and validation when
// both its bytes and its path (the base for relative resources) match.
func ReadSnapshot(path string, previous *Snapshot) (*Snapshot, error) {
	data, err := readConfig(path)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(data)
	if previous != nil && previous.path == path && previous.digest == digest {
		return previous, nil
	}
	cfg, err := decodeConfig(path, data)
	if err != nil {
		return nil, err
	}
	return &Snapshot{Config: cfg, path: path, digest: digest}, nil
}

func readConfig(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	const limit = 1 << 20
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errConfigFile
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errConfigFile
	}
	return data, nil
}

var errConfigFile = errors.New("configuration must be a regular file at most 1 MiB")
