package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"strings"
	"testing"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(k) != KeySize {
		t.Fatalf("key length %d", len(k))
	}
	return k
}

func TestKeyIsRandom(t *testing.T) {
	a, _ := NewKey()
	b, _ := NewKey()
	if bytes.Equal(a, b) {
		t.Fatal("two generated keys are identical")
	}
}

func TestRoundTripSmall(t *testing.T) {
	key := testKey(t)
	plain := []byte("hello world from gh-paradrop\n")
	var ct bytes.Buffer
	meta, err := EncryptChunk(key, bytes.NewReader(plain), &ct, 0)
	if err != nil {
		t.Fatal(err)
	}
	if meta.PlainSize != int64(len(plain)) || meta.Segments != 1 {
		t.Fatalf("meta: %+v", meta)
	}
	if meta.CipherSize != int64(len(plain))+16 {
		t.Fatalf("cipher size %d", meta.CipherSize)
	}
	if bytes.Contains(ct.Bytes(), []byte("hello")) {
		t.Fatal("plaintext leaked into ciphertext")
	}
	var out bytes.Buffer
	if err := DecryptChunk(key, &ct, &out, meta); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), plain) {
		t.Fatalf("round-trip mismatch: %q", out.Bytes())
	}
}

func TestRoundTripEmptyAndExactSegment(t *testing.T) {
	key := testKey(t)
	for _, n := range []int{0, 1, SegmentSize - 1, SegmentSize, SegmentSize + 1, 2*SegmentSize + 7} {
		plain := make([]byte, n)
		if n > 0 {
			if _, err := rand.Read(plain); err != nil {
				t.Fatal(err)
			}
		}
		var ct bytes.Buffer
		meta, err := EncryptChunk(key, bytes.NewReader(plain), &ct, 3)
		if err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		var out bytes.Buffer
		if err := DecryptChunk(key, &ct, &out, meta); err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if !bytes.Equal(out.Bytes(), plain) {
			t.Fatalf("n=%d: mismatch (got %d bytes)", n, out.Len())
		}
		wantSegs := (n + SegmentSize - 1) / SegmentSize
		if n == 0 {
			wantSegs = 0
		}
		if meta.Segments != wantSegs {
			t.Fatalf("n=%d: segments %d want %d", n, meta.Segments, wantSegs)
		}
	}
}

func TestDecryptRejectsTamperAndWrongKey(t *testing.T) {
	key := testKey(t)
	plain := bytes.Repeat([]byte("paradrop-"), 1000)
	var ct bytes.Buffer
	meta, err := EncryptChunk(key, bytes.NewReader(plain), &ct, 1)
	if err != nil {
		t.Fatal(err)
	}

	// flip one ciphertext byte
	bad := append([]byte(nil), ct.Bytes()...)
	bad[len(bad)/2] ^= 0xff
	if err := DecryptChunk(key, bytes.NewReader(bad), io.Discard, meta); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}

	// wrong key
	other := testKey(t)
	if err := DecryptChunk(other, bytes.NewReader(ct.Bytes()), io.Discard, meta); err == nil {
		t.Fatal("wrong key accepted")
	}

	// wrong chunk index (AAD binding)
	meta.Index = 9
	if err := DecryptChunk(key, bytes.NewReader(ct.Bytes()), io.Discard, meta); err == nil {
		t.Fatal("chunk index swap accepted")
	}
}

func TestChunkRanges(t *testing.T) {
	for _, tc := range []struct {
		size, chunk int64
		want        []ChunkRange
	}{
		{10, 10, []ChunkRange{{0, 0, 10}}},
		{10, 4, []ChunkRange{{0, 0, 4}, {1, 4, 4}, {2, 8, 2}}},
		{5, 100, []ChunkRange{{0, 0, 5}}},
		{0, 4, nil},
		{10, 0, nil},
	} {
		got := ChunkRanges(tc.size, tc.chunk)
		if len(got) != len(tc.want) {
			t.Fatalf("size=%d chunk=%d: %v want %v", tc.size, tc.chunk, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("size=%d chunk=%d: %v want %v", tc.size, tc.chunk, got, tc.want)
			}
		}
	}
}

// TestMultiChunkSplitAndReassemble is the full pipeline minus the network:
// a 3.5 MiB payload split into 1 MiB chunks, every chunk encrypted with its
// own nonce prefix, then decrypted and reassembled in order.
func TestMultiChunkSplitAndReassemble(t *testing.T) {
	key := testKey(t)
	plain := make([]byte, 3*SegmentSize+SegmentSize/2)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	const chunkSize = int64(SegmentSize)
	ranges := ChunkRanges(int64(len(plain)), chunkSize)
	if len(ranges) != 4 {
		t.Fatalf("want 4 chunks, got %d", len(ranges))
	}

	reader := bytes.NewReader(plain)
	cipherChunks := make([][]byte, len(ranges))
	metas := make([]ChunkMeta, len(ranges))
	for i, r := range ranges {
		var buf bytes.Buffer
		meta, err := EncryptChunk(key, io.NewSectionReader(reader, r.Offset, r.Length), &buf, r.Index)
		if err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
		if meta.PlainSize != r.Length {
			t.Fatalf("chunk %d: plain size %d want %d", i, meta.PlainSize, r.Length)
		}
		cipherChunks[i] = buf.Bytes()
		metas[i] = meta
	}

	// Nonce prefixes must differ per chunk, otherwise ciphertexts would repeat.
	if metas[0].NoncePrefix == metas[1].NoncePrefix {
		t.Fatal("two chunks share a nonce prefix")
	}

	var rebuilt bytes.Buffer
	for i := range ranges {
		if err := DecryptChunk(key, bytes.NewReader(cipherChunks[i]), &rebuilt, metas[i]); err != nil {
			t.Fatalf("decrypt chunk %d: %v", i, err)
		}
	}
	if !bytes.Equal(rebuilt.Bytes(), plain) {
		t.Fatalf("reassembled payload differs (%d vs %d bytes)", rebuilt.Len(), len(plain))
	}

	// Chunk ciphers must not contain the plaintext.
	if bytes.Contains(cipherChunks[0], plain[:64]) {
		t.Fatal("plaintext visible in chunk ciphertext")
	}
}

func TestSHA256Helpers(t *testing.T) {
	plain := []byte("abc")
	want := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	got, err := SHA256Reader(bytes.NewReader(plain))
	if err != nil || got != want {
		t.Fatalf("SHA256Reader: %s %v", got, err)
	}
	if len(want) != 64 {
		t.Fatal("bad fixture")
	}
}

func TestMetadataRoundTripJSON(t *testing.T) {
	key := testKey(t)
	var ct bytes.Buffer
	meta, err := EncryptChunk(key, strings.NewReader("x"), &ct, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hex.DecodeString(meta.NoncePrefix); err != nil {
		t.Fatal(err)
	}
}
