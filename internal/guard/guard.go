// Package guard holds the sanity checks that run before anything is encrypted
// or uploaded, plus the --dry-run reporting helper.
package guard

import (
	"errors"
	"fmt"
	"io"
)

const (
	// MinChunkSize is the smallest chunk accepted: 1 MiB.
	MinChunkSize int64 = 1 << 20
	// MaxChunkSize keeps a chunk safely under GitHub's 2 GB release-asset cap:
	// 1.98 GiB of plaintext leaves room for GCM tags and per-segment framing.
	MaxChunkSize int64 = 2<<30 - (16 << 20)
	// MaxChunks bounds how many release assets one payload may produce.
	MaxChunks = 2000
)

// ChunkCount is the number of chunks needed for size bytes at chunkSize each.
func ChunkCount(size, chunkSize int64) int {
	if size <= 0 || chunkSize <= 0 {
		return 0
	}
	return int((size + chunkSize - 1) / chunkSize)
}

// ValidatePush rejects an empty file, a nonsense chunk size, or a chunk plan
// that would exceed a GitHub release asset limit or the chunk-count cap.
func ValidatePush(size, chunkSize int64) error {
	switch {
	case size <= 0:
		return errors.New("file is empty: nothing to push")
	case chunkSize <= 0:
		return fmt.Errorf("chunk size must be positive, got %d", chunkSize)
	case chunkSize < MinChunkSize:
		return fmt.Errorf("chunk size %d is below the %d minimum", chunkSize, MinChunkSize)
	case chunkSize > MaxChunkSize:
		return fmt.Errorf("chunk size %d exceeds the safe maximum %d (GitHub release assets cap at 2 GB)", chunkSize, MaxChunkSize)
	}
	if n := ChunkCount(size, chunkSize); n > MaxChunks {
		return fmt.Errorf("%d chunks exceeds the %d cap: raise --chunk-size", n, MaxChunks)
	}
	return nil
}

// HumanSize formats a byte count as a short base-2 string, e.g. "500.0 MiB".
func HumanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// DryRun writes one "dry-run: ..." line describing an action that would have
// been taken. Every mutating command prints its plan through this when
// --dry-run is set, so nothing touches GitHub.
func DryRun(w io.Writer, format string, args ...any) {
	fmt.Fprintf(w, "dry-run: "+format+"\n", args...)
}
