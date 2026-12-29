package filedrop

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestFastCDCShiftInvarianceAndDedup(t *testing.T) {
	// Use compact 16KB / 64KB / 256KB bounds so unit test executes in milliseconds while exercising full FastCDC logic.
	cfg := CDCConfig{MinSize: 16 * 1024, AvgSize: 64 * 1024, MaxSize: 256 * 1024}

	// Build a 1 MiB random baseline file (v1) and a modified file (v2) with 32 KiB inserted at offset 100.
	base := make([]byte, 1024*1024)
	if _, err := rand.Read(base); err != nil {
		t.Fatal(err)
	}
	insert := make([]byte, 32*1024)
	if _, err := rand.Read(insert); err != nil {
		t.Fatal(err)
	}
	v2 := make([]byte, 0, len(base)+len(insert))
	v2 = append(v2, base[:100]...)
	v2 = append(v2, insert...)
	v2 = append(v2, base[100:]...)

	dir := t.TempDir()
	v1Path := filepath.Join(dir, "modpack_v1.bin")
	if err := os.WriteFile(v1Path, base, 0o600); err != nil {
		t.Fatal(err)
	}

	store := NewBasisStore(cfg)
	store.RefreshDir(dir)

	chunksV2, totalV2, err := ChunkReader(bytes.NewReader(v2), cfg)
	if err != nil || totalV2 != int64(len(v2)) {
		t.Fatalf("ChunkReader v2 failed: total=%d err=%v", totalV2, err)
	}

	partPath := filepath.Join(dir, "modpack_v2.bin.v6part")
	partFile, err := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer partFile.Close()

	missing, saved := store.ReconstructLocalMatches(partFile, 0, chunksV2, true)
	if saved < 700*1024 {
		t.Fatalf("expected FastCDC shift-invariant dedup to reuse >=700 KiB of 1 MiB shifted file, saved=%d missing=%d/%d",
			saved, len(missing), len(chunksV2))
	}
	t.Logf("FastCDC dedup reused %d / %d bytes (%.1f%%) despite 32 KiB insertion at offset 100",
		saved, totalV2, float64(saved)*100/float64(totalV2))
}

func TestEntropyAwareCompressionSkipsHighEntropyAndCompressesText(t *testing.T) {
	// 1. High-entropy random payload (simulates .zip / .mp4 / encrypted blob) must skip compression cleanly.
	rnd := make([]byte, 64*1024)
	_, _ = rand.Read(rnd)
	if ent := ShannonEntropy(rnd); ent <= entropySkipThreshold {
		t.Fatalf("expected high entropy > %.2f for random bytes, got %.2f", entropySkipThreshold, ent)
	}
	outRnd, codecRnd := CompressSmart(rnd, true)
	if codecRnd != CodecNone || len(outRnd) != len(rnd) {
		t.Fatalf("expected random payload skipped (CodecNone), got codec=%d len=%d", codecRnd, len(outRnd))
	}

	// 2. Structured low-entropy payload (simulates game maps / JSON / source / saves) must compress strongly via LZ4.
	txt := bytes.Repeat([]byte(`{"map":"war3_dota_6.83d","unit":"hero_01","hp":1200,"mana":650,"pos":[128,256]}`), 800)
	outTxt, codecTxt := CompressSmart(txt, true)
	if codecTxt != CodecLZ4 || len(outTxt) >= len(txt)/5 {
		t.Fatalf("expected strong LZ4 compression on structured data, codec=%d raw=%d comp=%d", codecTxt, len(txt), len(outTxt))
	}
	restored, err := DecompressSmart(outTxt, codecTxt, len(txt))
	if err != nil || !bytes.Equal(restored, txt) {
		t.Fatalf("round-trip decompress mismatch: err=%v len=%d", err, len(restored))
	}
}
