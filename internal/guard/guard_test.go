package guard

import (
	"bytes"
	"strings"
	"testing"
)

func TestValidatePush(t *testing.T) {
	for _, tc := range []struct {
		name             string
		size, chunkSize  int64
		wantErrSubstring string
	}{
		{"ok small", 10, MinChunkSize, ""},
		{"empty file", 0, MinChunkSize, "empty"},
		{"neg size", -1, MinChunkSize, "empty"},
		{"zero chunk", 10, 0, "positive"},
		{"chunk too small", 10, 1024, "below"},
		{"chunk above asset cap", 10, MaxChunkSize + 1, "safe maximum"},
		{"too many chunks", 5000 * MinChunkSize, MinChunkSize, "chunk"},
	} {
		err := ValidatePush(tc.size, tc.chunkSize)
		if tc.wantErrSubstring == "" {
			if err != nil {
				t.Errorf("%s: unexpected error %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.wantErrSubstring) {
			t.Errorf("%s: got %v, want error containing %q", tc.name, err, tc.wantErrSubstring)
		}
	}
}

func TestChunkCount(t *testing.T) {
	if got := ChunkCount(10, 4); got != 3 {
		t.Fatalf("10/4 = %d", got)
	}
	if got := ChunkCount(8, 4); got != 2 {
		t.Fatalf("8/4 = %d", got)
	}
	if got := ChunkCount(0, 4); got != 0 {
		t.Fatalf("0/4 = %d", got)
	}
}

func TestHumanSize(t *testing.T) {
	for n, want := range map[int64]string{
		0:             "0 B",
		1023:          "1023 B",
		1024:          "1.0 KiB",
		500 << 20:     "500.0 MiB",
		2 << 30:       "2.0 GiB",
		3<<20 + 1<<19: "3.5 MiB",
	} {
		if got := HumanSize(n); got != want {
			t.Errorf("HumanSize(%d) = %q want %q", n, got, want)
		}
	}
}

func TestDryRun(t *testing.T) {
	var b bytes.Buffer
	DryRun(&b, "would push %s in %d chunks", "f.bin", 3)
	if b.String() != "dry-run: would push f.bin in 3 chunks\n" {
		t.Fatalf("got %q", b.String())
	}
}
