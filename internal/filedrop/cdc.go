package filedrop

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

const (
	// Default FastCDC chunk bounds tuned for multi-GB P2P transfers (1 MiB average chunk).
	DefaultMinChunk = 256 * 1024
	DefaultAvgChunk = 1024 * 1024
	DefaultMaxChunk = 4 * 1024 * 1024

	// Compression codecs on the wire.
	CodecNone  uint8 = 0
	CodecFlate uint8 = 1
	CodecLZ4   uint8 = 2

	// Shannon entropy threshold (bits/byte, max 8.0). Payloads above 7.45 are already compressed/encrypted.
	entropySkipThreshold = 7.45
)

// CDCConfig configures FastCDC content-defined chunking bounds.
type CDCConfig struct {
	MinSize int
	AvgSize int
	MaxSize int
}

// DefaultCDCConfig returns the production 256 KiB / 1 MiB / 4 MiB normalized FastCDC config.
func DefaultCDCConfig() CDCConfig {
	return CDCConfig{
		MinSize: DefaultMinChunk,
		AvgSize: DefaultAvgChunk,
		MaxSize: DefaultMaxChunk,
	}
}

func (c CDCConfig) normalized() (minSz, avgSz, maxSz int, maskS, maskL uint64) {
	minSz = c.MinSize
	avgSz = c.AvgSize
	maxSz = c.MaxSize
	if avgSz <= 0 {
		avgSz = DefaultAvgChunk
	}
	if minSz <= 0 || minSz >= avgSz {
		minSz = avgSz / 4
		if minSz < 1024 {
			minSz = 1024
		}
	}
	if maxSz <= avgSz {
		maxSz = avgSz * 4
	}
	bits := 0
	for v := avgSz; v > 1; v >>= 1 {
		bits++
	}
	if bits < 4 {
		bits = 4
	}
	// Xia et al. Normalized Chunking: 1 extra bit before AvgSize (smaller probability),
	// 1 fewer bit after AvgSize (higher probability) to keep chunk sizes tightly distributed.
	maskS = (uint64(1) << (bits + 1)) - 1
	maskL = (uint64(1) << (bits - 1)) - 1
	return minSz, avgSz, maxSz, maskS, maskL
}

// ChunkMeta describes one content-addressed variable-length chunk in a file manifest.
type ChunkMeta struct {
	Index  uint32   `json:"i"`
	Offset int64    `json:"o"`
	Length uint32   `json:"l"`
	Hash   [32]byte `json:"h"`
}

var gearTable [256]uint64

func init() {
	// Deterministic 256x64-bit Gear lookup table seeded from SHA-256 so all OS builds cut identically.
	for i := 0; i < 256; i++ {
		var seed [16]byte
		copy(seed[:], "v6drop/gear/v1/")
		seed[15] = byte(i)
		sum := sha256.Sum256(seed[:])
		gearTable[i] = binary.LittleEndian.Uint64(sum[:8])
	}
}

// cutFastCDC returns the length of the next content-defined chunk inside buf.
func cutFastCDC(buf []byte, minSz, avgSz, maxSz int, maskS, maskL uint64) int {
	n := len(buf)
	if n <= minSz {
		return n
	}
	if n > maxSz {
		n = maxSz
	}
	normalPt := avgSz
	if normalPt > n {
		normalPt = n
	}
	var fp uint64
	i := minSz
	for ; i < normalPt; i++ {
		fp = (fp << 1) + gearTable[buf[i]]
		if (fp & maskS) == 0 {
			return i + 1
		}
	}
	for ; i < n; i++ {
		fp = (fp << 1) + gearTable[buf[i]]
		if (fp & maskL) == 0 {
			return i + 1
		}
	}
	return n
}

// ChunkReader scans r sequentially with normalized FastCDC and produces content-addressed ChunkMeta entries.
func ChunkReader(r io.Reader, cfg CDCConfig) ([]ChunkMeta, int64, error) {
	chunks, total, _, err := ChunkReaderWithHash(r, cfg)
	return chunks, total, err
}

// ChunkReaderWithHash scans r sequentially with normalized FastCDC while simultaneously computing
// the whole-file SHA-256 digest in the exact same single pass over disk.
func ChunkReaderWithHash(r io.Reader, cfg CDCConfig) ([]ChunkMeta, int64, [32]byte, error) {
	minSz, avgSz, maxSz, maskS, maskL := cfg.normalized()
	buf := make([]byte, maxSz*2)
	filled := 0
	var offset int64
	var idx uint32
	var out []ChunkMeta
	fileHasher := sha256.New()

	for {
		// Top up buffer so we always have at least maxSz bytes available unless EOF.
		for filled < maxSz {
			n, err := r.Read(buf[filled:])
			if n > 0 {
				filled += n
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return nil, offset, [32]byte{}, err
			}
		}
		if filled == 0 {
			break
		}
		cut := cutFastCDC(buf[:filled], minSz, avgSz, maxSz, maskS, maskL)
		slice := buf[:cut]
		_, _ = fileHasher.Write(slice)
		hash := sha256.Sum256(slice)
		out = append(out, ChunkMeta{
			Index:  idx,
			Offset: offset,
			Length: uint32(cut),
			Hash:   hash,
		})
		offset += int64(cut)
		idx++
		if cut < filled {
			copy(buf, buf[cut:filled])
		}
		filled -= cut
	}
	var fileSum [32]byte
	copy(fileSum[:], fileHasher.Sum(nil))
	return out, offset, fileSum, nil
}

// ShannonEntropy computes 8-bit Shannon entropy (0.0..8.0 bits/byte) by sampling up to 4 KiB
// across the start, middle, and tail of data so structured headers on compressed archives do not mislead it.
func ShannonEntropy(data []byte) float64 {
	n := len(data)
	if n == 0 {
		return 0
	}
	var freq [256]uint32
	var sampled uint32
	addSlice := func(s []byte) {
		for _, b := range s {
			freq[b]++
		}
		sampled += uint32(len(s))
	}
	if n <= 4096 {
		addSlice(data)
	} else {
		addSlice(data[:1536])
		mid := n/2 - 768
		addSlice(data[mid : mid+1536])
		addSlice(data[n-1024:])
	}
	if sampled == 0 {
		return 0
	}
	inv := 1.0 / float64(sampled)
	var ent float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) * inv
		ent -= p * math.Log2(p)
	}
	return ent
}

// CompressSmart performs fast entropy-gated LZ4 block compression (400-900 MB/s per core).
// Already compressed or encrypted chunks bypass compression in microseconds, and compressed
// output is adopted only when it saves >= 8%.
func CompressSmart(raw []byte, enabled bool) ([]byte, uint8) {
	if !enabled || len(raw) < 512 {
		return raw, CodecNone
	}
	if ShannonEntropy(raw) > entropySkipThreshold {
		return raw, CodecNone
	}

	if comp := LZ4CompressBlock(raw); len(comp) > 0 && len(comp) < (len(raw)*92)/100 {
		return comp, CodecLZ4
	}
	return raw, CodecNone
}

// DecompressSmart reverses CompressSmart (supporting both LZ4 and legacy Flate) with a strict output cap.
func DecompressSmart(payload []byte, codec uint8, maxOut int) ([]byte, error) {
	switch codec {
	case CodecNone:
		if maxOut > 0 && len(payload) > maxOut {
			return nil, fmt.Errorf("raw chunk size %d exceeds max %d", len(payload), maxOut)
		}
		return payload, nil
	case CodecLZ4:
		return LZ4DecompressBlock(payload, maxOut)
	case CodecFlate:
		fr := flate.NewReader(bytes.NewReader(payload))
		defer fr.Close()
		var r io.Reader = fr
		if maxOut > 0 {
			r = io.LimitReader(fr, int64(maxOut)+1)
		}
		out, err := io.ReadAll(r)
		if err != nil {
			return nil, fmt.Errorf("flate decompress: %w", err)
		}
		if maxOut > 0 && len(out) > maxOut {
			return nil, fmt.Errorf("decompressed chunk exceeds limit %d", maxOut)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported chunk codec %d", codec)
	}
}
