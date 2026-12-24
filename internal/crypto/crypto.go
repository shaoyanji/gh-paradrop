// Package crypto implements the streaming AES-256-GCM encryption and file
// chunking paradrop performs locally before anything is uploaded.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
)

const (
	// DefaultChunkSize is the plaintext size of one chunk: 500 MiB, well
	// under GitHub's 2 GB release-asset limit.
	DefaultChunkSize int64 = 500 << 20

	// SegmentSize is the largest plaintext encrypted by a single AES-GCM
	// call. A chunk is a sequence of segments, so encryption and decryption
	// are streaming: memory use is bounded by SegmentSize, not chunk size.
	SegmentSize = 1 << 20

	// KeySize is the AES-256 key length in bytes.
	KeySize = 32

	// NoncePrefixSize is the random per-chunk prefix of the 12-byte GCM nonce;
	// the remaining 8 bytes are a big-endian segment counter.
	NoncePrefixSize = 4
	nonceSize       = 12
)

// ChunkRange is one slice of the plaintext file: Index, byte Offset and Length.
type ChunkRange struct {
	Index  int
	Offset int64
	Length int64
}

// ChunkRanges splits a file of size bytes into ranges of at most chunkSize.
func ChunkRanges(size, chunkSize int64) []ChunkRange {
	if size <= 0 || chunkSize <= 0 {
		return nil
	}
	var out []ChunkRange
	for off, i := int64(0), 0; off < size; i, off = i+1, off+chunkSize {
		l := chunkSize
		if off+l > size {
			l = size - off
		}
		out = append(out, ChunkRange{Index: i, Offset: off, Length: l})
	}
	return out
}

// ChunkMeta describes one encrypted chunk as it is recorded in keys.json.
type ChunkMeta struct {
	Index       int    `json:"index"`
	Asset       string `json:"asset"`
	PlainSize   int64  `json:"plain_size"`
	CipherSize  int64  `json:"cipher_size"`
	PlainSHA256 string `json:"plain_sha256"`
	NoncePrefix string `json:"nonce_prefix"`
	Segments    int    `json:"segments"`
}

// NewKey returns a fresh random AES-256 key.
func NewKey() ([]byte, error) {
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("key must be %d bytes, got %d", KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// aad binds a segment's ciphertext to its chunk index.
func aad(index int) []byte { return []byte("paradrop:v1:" + strconv.Itoa(index)) }

func nonceFor(prefix []byte, seg int) []byte {
	n := make([]byte, nonceSize)
	copy(n, prefix)
	binary.BigEndian.PutUint64(n[NoncePrefixSize:], uint64(seg))
	return n
}

// EncryptChunk reads plaintext from r until EOF, encrypts it as a sequence of
// AES-256-GCM segments into w, and returns the metadata needed to decrypt it.
// A random 4-byte prefix plus the segment counter makes every nonce unique;
// index is authenticated as additional data so chunks cannot be swapped.
func EncryptChunk(key []byte, r io.Reader, w io.Writer, index int) (ChunkMeta, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return ChunkMeta{}, err
	}
	prefix := make([]byte, NoncePrefixSize)
	if _, err := rand.Read(prefix); err != nil {
		return ChunkMeta{}, err
	}
	meta := ChunkMeta{Index: index, NoncePrefix: hex.EncodeToString(prefix)}
	sum := sha256.New()
	buf := make([]byte, SegmentSize)
	for seg := 0; ; seg++ {
		n, rerr := io.ReadFull(r, buf)
		if rerr == io.EOF && n == 0 {
			break
		}
		if rerr != nil && rerr != io.ErrUnexpectedEOF {
			return ChunkMeta{}, rerr
		}
		sum.Write(buf[:n])
		ct := gcm.Seal(nil, nonceFor(prefix, seg), buf[:n], aad(index))
		if _, werr := w.Write(ct); werr != nil {
			return ChunkMeta{}, werr
		}
		meta.PlainSize += int64(n)
		meta.CipherSize += int64(len(ct))
		meta.Segments++
		if n < SegmentSize {
			break
		}
	}
	meta.PlainSHA256 = hex.EncodeToString(sum.Sum(nil))
	return meta, nil
}

// DecryptChunk reverses EncryptChunk: it reads exactly meta.CipherSize bytes
// from r, decrypts segment by segment into w, and verifies the plaintext size
// and sha256 recorded in the metadata.
func DecryptChunk(key []byte, r io.Reader, w io.Writer, meta ChunkMeta) error {
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}
	prefix, err := hex.DecodeString(meta.NoncePrefix)
	if err != nil || len(prefix) != NoncePrefixSize {
		return fmt.Errorf("invalid nonce prefix %q", meta.NoncePrefix)
	}
	if meta.Segments < 0 || meta.PlainSize < 0 || meta.CipherSize < 0 {
		return errors.New("negative chunk metadata")
	}
	segCipher := int64(SegmentSize + gcm.Overhead())
	sum := sha256.New()
	var written int64
	for seg := 0; seg < meta.Segments; seg++ {
		want := segCipher
		if seg == meta.Segments-1 {
			want = meta.CipherSize - int64(seg)*segCipher
		}
		if want < int64(gcm.Overhead()) || want > segCipher {
			return fmt.Errorf("segment %d: bad ciphertext length %d", seg, want)
		}
		ct := make([]byte, want)
		if _, err := io.ReadFull(r, ct); err != nil {
			return fmt.Errorf("segment %d: %w", seg, err)
		}
		pt, err := gcm.Open(nil, nonceFor(prefix, seg), ct, aad(meta.Index))
		if err != nil {
			return fmt.Errorf("segment %d: authentication failed: %w", seg, err)
		}
		sum.Write(pt)
		if _, err := w.Write(pt); err != nil {
			return err
		}
		written += int64(len(pt))
	}
	if written != meta.PlainSize {
		return fmt.Errorf("chunk plaintext size %d != metadata %d", written, meta.PlainSize)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != meta.PlainSHA256 {
		return fmt.Errorf("chunk sha256 mismatch: got %s want %s", got, meta.PlainSHA256)
	}
	return nil
}

// SHA256File returns the hex sha256 of a whole file.
func SHA256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SHA256Reader returns the hex sha256 of everything read from r.
func SHA256Reader(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
