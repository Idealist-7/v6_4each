package filedrop

import (
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxBasisIndexedFiles = 256
	maxBasisIndexChunks  = 16384
)

type basisLoc struct {
	path   string
	offset int64
	length uint32
}

type indexedFileStamp struct {
	size    int64
	modTime time.Time
}

// BasisStore caches content-addressed FastCDC chunk locations of files in the local receive directory
// so updated game modpacks, archives, or re-sent folders reuse identical local blocks with 0 wire traffic.
type BasisStore struct {
	mu     sync.RWMutex
	cfg    CDCConfig
	stamps map[string]indexedFileStamp
	byHash map[[32]byte]basisLoc
}

// NewBasisStore creates an empty local chunk deduplication index.
func NewBasisStore(cfg CDCConfig) *BasisStore {
	return &BasisStore{
		cfg:    cfg,
		stamps: make(map[string]indexedFileStamp),
		byHash: make(map[[32]byte]basisLoc),
	}
}

// RefreshDir scans regular files inside dir (non-recursively, skipping .v6part temp files)
// and indexes any newly added or modified files incrementally.
func (b *BasisStore) RefreshDir(dir string) {
	if dir == "" {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	indexedCount := 0
	for _, ent := range entries {
		if ent.IsDir() || indexedCount >= maxBasisIndexedFiles {
			continue
		}
		name := ent.Name()
		if strings.HasSuffix(name, ".v6part") || strings.HasSuffix(name, ".tmp") {
			continue
		}
		info, err := ent.Info()
		if err != nil || info.Size() == 0 {
			continue
		}
		fullPath := filepath.Join(dir, name)
		indexedCount++

		b.mu.RLock()
		prev, known := b.stamps[fullPath]
		curCount := len(b.byHash)
		b.mu.RUnlock()
		if known && prev.size == info.Size() && prev.modTime.Equal(info.ModTime()) {
			continue
		}
		if curCount >= maxBasisIndexChunks {
			continue
		}
		b.IndexFile(fullPath)
	}
}

// IndexFile runs FastCDC on path and registers its chunks for future cross-file deduplication.
func (b *BasisStore) IndexFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || info.IsDir() || info.Size() == 0 {
		return
	}
	chunks, _, err := ChunkReader(f, b.cfg)
	if err != nil {
		return
	}

	b.mu.Lock()
	b.stamps[path] = indexedFileStamp{size: info.Size(), modTime: info.ModTime()}
	for _, c := range chunks {
		if len(b.byHash) >= maxBasisIndexChunks {
			break
		}
		b.byHash[c.Hash] = basisLoc{
			path:   path,
			offset: c.Offset,
			length: c.Length,
		}
	}
	b.mu.Unlock()
}

// ReadVerifiedBlock attempts to read and SHA-256 verify a locally cached block by hash.
func (b *BasisStore) ReadVerifiedBlock(hash [32]byte, expectedLen uint32) ([]byte, bool) {
	b.mu.RLock()
	loc, ok := b.byHash[hash]
	b.mu.RUnlock()
	if !ok || loc.length != expectedLen {
		return nil, false
	}
	f, err := os.Open(loc.path)
	if err != nil {
		return nil, false
	}
	defer f.Close()

	buf := make([]byte, expectedLen)
	if _, err := f.ReadAt(buf, loc.offset); err != nil && err != io.EOF {
		return nil, false
	}
	if sha256.Sum256(buf) != hash {
		return nil, false
	}
	return buf, true
}

// ReconstructLocalMatches checks both an existing partial file (for instant crash/roaming resume)
// and BasisStore (for cross-file deduplication), populates matching verified blocks straight into
// partFile at their exact target offsets, and returns the remaining missing chunk indices.
func (b *BasisStore) ReconstructLocalMatches(partFile *os.File, partSize int64, chunks []ChunkMeta, allowDedup bool) (missing []uint32, savedBytes int64) {
	if !allowDedup {
		missing = make([]uint32, len(chunks))
		for i, c := range chunks {
			missing[i] = c.Index
		}
		return missing, 0
	}

	scratch := make([]byte, 0)
	for _, c := range chunks {
		// 1. Fast resume: check whether partFile already holds this exact verified chunk at c.Offset.
		if partFile != nil && c.Offset+int64(c.Length) <= partSize {
			if cap(scratch) < int(c.Length) {
				scratch = make([]byte, c.Length)
			}
			buf := scratch[:c.Length]
			if _, err := partFile.ReadAt(buf, c.Offset); err == nil {
				if sha256.Sum256(buf) == c.Hash {
					savedBytes += int64(c.Length)
					continue
				}
			}
		}

		// 2. Cross-file FastCDC dedup: look up identical block anywhere in BasisStore.
		if b != nil && partFile != nil {
			if blk, ok := b.ReadVerifiedBlock(c.Hash, c.Length); ok {
				if _, err := partFile.WriteAt(blk, c.Offset); err == nil {
					savedBytes += int64(c.Length)
					continue
				}
			}
		}

		missing = append(missing, c.Index)
	}
	return missing, savedBytes
}
