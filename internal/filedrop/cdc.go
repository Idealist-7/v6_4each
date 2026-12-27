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
	"sync"
)

const (
	// Default FastCDC chunk bounds tuned for multi-GB P2P transfers (1 MiB average chunk).
	DefaultMinChunk = 256 * 1024
	DefaultAvgChunk = 1024 * 1024
	DefaultMaxChunk = 4 * 1024 * 1024

	// Compression codecs on the wire.
	CodecNone  uint8 = 0
	CodecFlate uint8 = 1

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
	minSz, avgSz, maxSz, maskS, maskL := cfg.normalized()
	buf := make([]byte, maxSz*2)
	filled := 0
	var offset int64
	var idx uint32
	var out []ChunkMeta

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
				return nil, offset, err
			}
		}
		if filled == 0 {
			break
		}
		cut := cutFastCDC(buf[:filled], minSz, avgSz, maxSz, maskS, maskL)
		hash := sha256.Sum256(buf[:cut])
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
	return out, offset, nil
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

var flateWriterPool = sync.Pool{
	New: func() any {
		w, _ := flate.NewWriter(io.Discard, flate.BestSpeed)
		return w
	},
}

// CompressSmart performs fast entropy-gated compression. Already compressed or encrypted chunks
// bypass compression in microseconds, and compressed output is adopted only when it saves >= 8%.
func CompressSmart(raw []byte, enabled bool) ([]byte, uint8) {
	if !enabled || len(raw) < 512 {
		return raw, CodecNone
	}
	if ShannonEntropy(raw) > entropySkipThreshold {
		return raw, CodecNone
	}

	var buf bytes.Buffer
	buf.Grow(len(raw) / 2)
	fw := flateWriterPool.Get().(*flate.Writer)
	fw.Reset(&buf)
	_, err1 := fw.Write(raw)
	err2 := fw.Close()
	flateWriterPool.Put(fw)
	if err1 != nil || err2 != nil {
		return raw, CodecNone
	}
	comp := buf.Bytes()
	if len(comp) == 0 || len(comp) >= (len(raw)*92)/100 {
		return raw, CodecNone
	}
	return comp, CodecFlate
}

// DecompressSmart reverses CompressSmart with a strict output cap to guard against zip bombs.
func DecompressSmart(payload []byte, codec uint8, maxOut int) ([]byte, error) {
	switch codec {
	case CodecNone:
		if maxOut > 0 && len(payload) > maxOut {
			return nil, fmt.Errorf("raw chunk size %d exceeds max %d", len(payload), maxOut)
		}
		return payload, nil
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
