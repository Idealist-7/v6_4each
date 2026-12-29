package filedrop

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	lz4HashLog   = 14
	lz4HashSize  = 1 << lz4HashLog
	lz4HashShift = 32 - lz4HashLog
	lz4HashPrime = 2654435761
	lz4MinMatch  = 4
	lz4LastLit   = 5
	lz4MFLimit   = 12
	lz4MaxDist   = 65535
)

var (
	errLZ4Corrupt  = errors.New("corrupt LZ4 block")
	errLZ4Overflow = errors.New("LZ4 decompressed output exceeds max limit")
)

// LZ4CompressBlock compresses src into standard LZ4 raw block format (zero external deps).
// Returns nil if the input is incompressible (output would not shrink).
func LZ4CompressBlock(src []byte) []byte {
	n := len(src)
	if n < lz4MFLimit+1 {
		return nil
	}

	// Destination cap equals len(src): if compressed size reaches len(src), abort early (incompressible).
	dst := make([]byte, 0, n)
	var table [lz4HashSize]int32
	for i := range table {
		table[i] = -1
	}

	limit := n - lz4MFLimit
	matchLimit := n - lz4LastLit
	anchor := 0
	s := 0

	emitLen := func(v int) {
		for v >= 255 {
			dst = append(dst, 255)
			v -= 255
		}
		dst = append(dst, byte(v))
	}

	for s < limit {
		// Fast forward scan with adaptive step when encountering incompressible spans.
		step := 1
		nextStep := 1 << 6
		var ref int
		found := false

		for s < limit {
			seq := binary.LittleEndian.Uint32(src[s:])
			h := (seq * lz4HashPrime) >> lz4HashShift
			ref = int(table[h])
			table[h] = int32(s)

			if ref >= 0 && s-ref <= lz4MaxDist && binary.LittleEndian.Uint32(src[ref:]) == seq {
				found = true
				break
			}
			s += step
			nextStep++
			step = nextStep >> 6
		}
		if !found {
			break
		}

		// Extend match backwards while both pointers stay inside the current literal run.
		for s > anchor && ref > 0 && src[s-1] == src[ref-1] {
			s--
			ref--
		}

		litLen := s - anchor
		offset := s - ref

		// Extend match forwards up to matchLimit.
		s += lz4MinMatch
		ref += lz4MinMatch
		for s < matchLimit && src[s] == src[ref] {
			s++
			ref++
		}
		matchLen := (s - anchor - litLen) - lz4MinMatch

		// Early bailout if compressed representation cannot beat raw length.
		if len(dst)+litLen+16 >= n {
			return nil
		}

		tokIdx := len(dst)
		dst = append(dst, 0)
		var tok byte
		if litLen >= 15 {
			tok = 0xF0
			emitLen(litLen - 15)
		} else {
			tok = byte(litLen << 4)
		}
		dst = append(dst, src[anchor:anchor+litLen]...)

		dst = append(dst, byte(offset), byte(offset>>8))
		if matchLen >= 15 {
			tok |= 0x0F
			emitLen(matchLen - 15)
		} else {
			tok |= byte(matchLen)
		}
		dst[tokIdx] = tok

		anchor = s
		if s < limit {
			// Index the position just before next anchor for tighter chains.
			prevSeq := binary.LittleEndian.Uint32(src[s-2:])
			table[(prevSeq*lz4HashPrime)>>lz4HashShift] = int32(s - 2)
		}
	}

	// Emit trailing literals.
	lastLit := n - anchor
	if len(dst)+lastLit+1+(lastLit/255) >= n {
		return nil
	}
	if lastLit >= 15 {
		dst = append(dst, 0xF0)
		emitLen(lastLit - 15)
	} else {
		dst = append(dst, byte(lastLit<<4))
	}
	dst = append(dst, src[anchor:]...)
	return dst
}

// LZ4DecompressBlock decodes a standard LZ4 raw block with strict bounds checking against maxOut.
func LZ4DecompressBlock(src []byte, maxOut int) ([]byte, error) {
	if len(src) == 0 {
		return nil, errLZ4Corrupt
	}
	initCap := len(src) * 2
	if maxOut > 0 && initCap > maxOut {
		initCap = maxOut
	}
	dst := make([]byte, 0, initCap)
	si := 0
	sn := len(src)

	for si < sn {
		tok := src[si]
		si++

		// 1. Literal length
		litLen := int(tok >> 4)
		if litLen == 15 {
			for {
				if si >= sn {
					return nil, errLZ4Corrupt
				}
				b := int(src[si])
				si++
				litLen += b
				if maxOut > 0 && len(dst)+litLen > maxOut {
					return nil, errLZ4Overflow
				}
				if b != 255 {
					break
				}
			}
		}
		if si+litLen > sn {
			return nil, errLZ4Corrupt
		}
		if maxOut > 0 && len(dst)+litLen > maxOut {
			return nil, errLZ4Overflow
		}
		dst = append(dst, src[si:si+litLen]...)
		si += litLen

		// End of block occurs immediately after trailing literals.
		if si >= sn {
			break
		}

		// 2. Match offset (little-endian uint16, must be >= 1 and <= len(dst))
		if si+2 > sn {
			return nil, errLZ4Corrupt
		}
		offset := int(binary.LittleEndian.Uint16(src[si:]))
		si += 2
		if offset == 0 || offset > len(dst) {
			return nil, fmt.Errorf("%w: invalid offset %d at out=%d", errLZ4Corrupt, offset, len(dst))
		}

		// 3. Match length
		matchLen := int(tok&0x0F) + lz4MinMatch
		if (tok & 0x0F) == 15 {
			for {
				if si >= sn {
					return nil, errLZ4Corrupt
				}
				b := int(src[si])
				si++
				matchLen += b
				if maxOut > 0 && len(dst)+matchLen > maxOut {
					return nil, errLZ4Overflow
				}
				if b != 255 {
					break
				}
			}
		}
		if maxOut > 0 && len(dst)+matchLen > maxOut {
			return nil, errLZ4Overflow
		}

		// Copy match bytes (supports overlapping RLE copies when offset < matchLen).
		matchStart := len(dst) - offset
		if offset >= matchLen {
			dst = append(dst, dst[matchStart:matchStart+matchLen]...)
		} else {
			for i := 0; i < matchLen; i++ {
				dst = append(dst, dst[matchStart+i])
			}
		}
	}
	return dst, nil
}
