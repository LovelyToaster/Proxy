package stats

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const (
	persistMagic   uint32 = 0x50535431 // "PST1"
	persistVersion uint16 = 1
	maxPersistSize        = 32 << 20
)

type persistedPayload struct {
	SavedAt time.Time `json:"saved_at"`
	Slots   []Slot    `json:"slots"`
}

// Load restores rolling history slots from the configured persistence file.
// Missing file is treated as a clean initial state with nil error.
func (s *Store) Load(now time.Time) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	file := s.persistFile
	enabled := s.persistEnabled
	s.mu.Unlock()

	if !enabled || file == "" {
		return nil
	}
	payload, err := loadPersistFile(file)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.mergeSlotsLocked(payload.Slots)
	s.pruneLocked(now)
	if !payload.SavedAt.IsZero() {
		s.lastSavedAt = payload.SavedAt
	}
	return nil
}

// Save writes the current rolling history atomically to disk.
func (s *Store) Save(now time.Time) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if !s.persistEnabled || s.persistFile == "" {
		s.mu.Unlock()
		return nil
	}
	s.pruneLocked(now)
	file := s.persistFile
	payload := persistedPayload{
		SavedAt: now.UTC(),
		Slots:   cloneSlots(s.slots),
	}
	s.mu.Unlock()

	if err := savePersistFile(file, payload); err != nil {
		return err
	}

	s.mu.Lock()
	s.lastSavedAt = payload.SavedAt
	s.mu.Unlock()
	return nil
}

func (s *Store) mergeSlotsLocked(loaded []Slot) {
	if len(loaded) == 0 {
		return
	}
	byUnix := make(map[int64]Slot, len(s.slots)+len(loaded))
	for _, sl := range loaded {
		if sl.StartUnix <= 0 {
			continue
		}
		aligned := sl.StartUnix - (sl.StartUnix % BucketSeconds)
		sl.StartUnix = aligned
		byUnix[aligned] = cloneSlot(sl)
	}
	for _, sl := range s.slots {
		byUnix[sl.StartUnix] = cloneSlot(sl)
	}
	merged := make([]Slot, 0, len(byUnix))
	for _, sl := range byUnix {
		merged = append(merged, sl)
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i].StartUnix < merged[j].StartUnix })
	s.slots = merged
}

func cloneSlots(src []Slot) []Slot {
	out := make([]Slot, len(src))
	for i, sl := range src {
		out[i] = cloneSlot(sl)
	}
	return out
}

func cloneSlot(sl Slot) Slot {
	cp := sl
	if len(sl.Outbounds) > 0 {
		cp.Outbounds = make(map[string]OutboundCounters, len(sl.Outbounds))
		for k, v := range sl.Outbounds {
			cp.Outbounds[k] = v
		}
	}
	if len(sl.DNS.Upstreams) > 0 {
		cp.DNS.Upstreams = make(map[string]DNSUpstreamCounters, len(sl.DNS.Upstreams))
		for k, v := range sl.DNS.Upstreams {
			cp.DNS.Upstreams[k] = v
		}
	}
	return cp
}

func encodePersist(w io.Writer, payload persistedPayload) error {
	var body bytes.Buffer
	var header [6]byte
	binary.BigEndian.PutUint32(header[0:4], persistMagic)
	binary.BigEndian.PutUint16(header[4:6], persistVersion)
	body.Write(header[:])

	gz := gzip.NewWriter(&body)
	if err := json.NewEncoder(gz).Encode(payload); err != nil {
		_ = gz.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}

	sum := crc32.ChecksumIEEE(body.Bytes())
	var footer [4]byte
	binary.BigEndian.PutUint32(footer[:], sum)
	if _, err := w.Write(body.Bytes()); err != nil {
		return err
	}
	_, err := w.Write(footer[:])
	return err
}

func decodePersist(r io.Reader) (persistedPayload, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxPersistSize+1))
	if err != nil {
		return persistedPayload{}, err
	}
	if len(data) > maxPersistSize {
		return persistedPayload{}, errors.New("stats persistence: file exceeds size limit")
	}
	if len(data) < 10 {
		return persistedPayload{}, errors.New("stats persistence: file too small")
	}
	bodyLen := len(data) - 4
	expectedCRC := binary.BigEndian.Uint32(data[bodyLen:])
	actualCRC := crc32.ChecksumIEEE(data[:bodyLen])
	if expectedCRC != actualCRC {
		return persistedPayload{}, errors.New("stats persistence: CRC32 checksum mismatch")
	}
	magic := binary.BigEndian.Uint32(data[0:4])
	if magic != persistMagic {
		return persistedPayload{}, errors.New("stats persistence: invalid magic header")
	}
	version := binary.BigEndian.Uint16(data[4:6])
	if version != persistVersion {
		return persistedPayload{}, fmt.Errorf("stats persistence: unsupported version %d", version)
	}
	gz, err := gzip.NewReader(bytes.NewReader(data[6:bodyLen]))
	if err != nil {
		return persistedPayload{}, fmt.Errorf("stats persistence: gzip header: %w", err)
	}
	defer gz.Close()
	var payload persistedPayload
	if err := json.NewDecoder(io.LimitReader(gz, maxPersistSize)).Decode(&payload); err != nil {
		return persistedPayload{}, fmt.Errorf("stats persistence: decode payload: %w", err)
	}
	return payload, nil
}

func savePersistFile(path string, payload persistedPayload) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "stats_*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()
	if err := encodePersist(tmp, payload); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return replaceFile(tmpPath, path)
}

func loadPersistFile(path string) (persistedPayload, error) {
	f, err := os.Open(path)
	if err != nil {
		return persistedPayload{}, err
	}
	defer f.Close()
	return decodePersist(f)
}

func replaceFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	_ = os.Remove(dst)
	return os.Rename(src, dst)
}
