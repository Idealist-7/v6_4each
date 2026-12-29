package filedrop

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
)

func TestLZ4BlockRoundTripAndBoundsSafety(t *testing.T) {
	cases := []struct {
		name      string
		data      []byte
		wantShrink bool
	}{
		{
			name:      "all_zeros_rle",
			data:      make([]byte, 256*1024),
			wantShrink: true,
		},
		{
			name: "structured_json_logs",
			data: func() []byte {
				var b bytes.Buffer
				for i := 0; i < 4000; i++ {
					fmt.Fprintf(&b, `{"seq":%05d,"peer":"node-alpha","rtt_ms":34.5,"status":"connected"}`+"\n", i)
				}
				return b.Bytes()
			}(),
			wantShrink: true,
		},
		{
			name: "short_repeating_pattern",
			data: bytes.Repeat([]byte("ABC"), 5000),
			wantShrink: true,
		},
		{
			name: "mixed_text_and_random",
			data: func() []byte {
				rng := rand.New(rand.NewSource(42))
				out := make([]byte, 128*1024)
				copy(out[:64*1024], bytes.Repeat([]byte("v6_4each_fast_block_"), 3300))
				_, _ = rng.Read(out[64*1024:])
				return out
			}(),
			wantShrink: true,
		},
		{
			name: "pure_random_incompressible",
			data: func() []byte {
				rng := rand.New(rand.NewSource(99))
				out := make([]byte, 64*1024)
				_, _ = rng.Read(out)
				return out
			}(),
			wantShrink: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			comp := LZ4CompressBlock(tc.data)
			if tc.wantShrink {
				if comp == nil || len(comp) >= len(tc.data) {
					t.Fatalf("expected compressed output < %d, got %d", len(tc.data), len(comp))
				}
				dec, err := LZ4DecompressBlock(comp, len(tc.data))
				if err != nil {
					t.Fatalf("decompress failed: %v", err)
				}
				if !bytes.Equal(dec, tc.data) {
					t.Fatalf("round-trip mismatch (got %d bytes, want %d)", len(dec), len(tc.data))
				}
			} else if comp != nil {
				// Even if random somehow shrunk slightly, round-trip must still be exact.
				dec, err := LZ4DecompressBlock(comp, len(tc.data))
				if err != nil || !bytes.Equal(dec, tc.data) {
					t.Fatalf("unexpected random round-trip failure: err=%v", err)
				}
			}
		})
	}

	// Corrupt / hostile inputs must never panic and must enforce maxOut strictly.
	badInputs := [][]byte{
		{},
		{0xF0},                   // truncated literal length
		{0x40, 1, 2},             // truncated literals
		{0x10, 'A', 0x00, 0x00},  // zero offset
		{0x10, 'A', 0xFF, 0x00},  // offset > len(dst)
		{0x1F, 'A', 0x01, 0x00, 255, 255, 255}, // bomb / overflow
	}
	for i, bad := range badInputs {
		if _, err := LZ4DecompressBlock(bad, 64); err == nil {
			t.Fatalf("bad input #%d unexpectedly succeeded", i)
		}
	}
}
