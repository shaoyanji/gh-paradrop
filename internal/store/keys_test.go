package store

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shaoyanji/gh-paradrop/internal/crypto"
)

func newTestKeys(t *testing.T) *Keys {
	t.Helper()
	key, err := crypto.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return NewKeys(key)
}

// TestKeysJSONSerialization is the keys.json contract: marshal -> parse gives
// the same document, the key round-trips byte for byte, and unknown versions
// or non-base64 keys are refused.
func TestKeysJSONSerialization(t *testing.T) {
	k := newTestKeys(t)
	entry := File{
		ID:         "pd-20261224-abc123",
		Name:       "hello-world.txt",
		Size:       34,
		SHA256:     strings.Repeat("a", 64),
		ChunkSize:  crypto.DefaultChunkSize,
		CreatedAt:  "2026-12-24T22:00:00Z",
		ReleaseID:  42,
		ReleaseTag: "pd-20261224-abc123",
		Chunks: []crypto.ChunkMeta{{
			Index:       0,
			Asset:       "pd-20261224-abc123-0000.pdp",
			PlainSize:   34,
			CipherSize:  50,
			PlainSHA256: strings.Repeat("b", 64),
			NoncePrefix: "0a1b2c3d",
			Segments:    1,
		}},
	}
	k.Add(entry)

	raw, err := k.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatal("keys.json must end with a newline")
	}
	// It must be valid JSON with the documented top-level keys.
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("keys.json is not JSON: %v", err)
	}
	for _, key := range []string{"version", "key", "files"} {
		if _, ok := generic[key]; !ok {
			t.Fatalf("keys.json missing %q", key)
		}
	}

	got, err := ParseKeys(raw)
	if err != nil {
		t.Fatalf("ParseKeys: %v", err)
	}
	if got.Version != KeysVersion || got.Key != k.Key || len(got.Files) != 1 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	if got.Files[0].ID != entry.ID || got.Files[0].Name != entry.Name || got.Files[0].Size != entry.Size {
		t.Fatalf("entry mismatch: %+v", got.Files[0])
	}
	if len(got.Files[0].Chunks) != 1 || got.Files[0].Chunks[0].Asset != entry.Chunks[0].Asset || got.Files[0].Chunks[0].NoncePrefix != "0a1b2c3d" {
		t.Fatalf("chunk meta mismatch: %+v", got.Files[0].Chunks)
	}
	// The decoded key must equal the original bytes.
	kb, err := got.KeyBytes()
	if err != nil || len(kb) != crypto.KeySize {
		t.Fatalf("KeyBytes: %v len=%d", err, len(kb))
	}
	orig, _ := k.KeyBytes()
	if !bytes.Equal(kb, orig) {
		t.Fatal("key bytes changed across round-trip")
	}
	// A second marshal is byte-identical (stable output).
	raw2, _ := got.Marshal()
	if !bytes.Equal(raw, raw2) {
		t.Fatal("keys.json marshal is not stable")
	}
}

func TestParseKeysRejectsBadInput(t *testing.T) {
	for name, body := range map[string]string{
		"not json":    "nope",
		"bad version": `{"version": 2, "key": ""}`,
		"short key":   `{"version": 1, "key": "` + base64.StdEncoding.EncodeToString([]byte("short")) + `"}`,
		"not base64":  `{"version": 1, "key": "!!!"}`,
		"missing key": `{"version": 1}`,
	} {
		if _, err := ParseKeys([]byte(body)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestKeysFindAndRemove(t *testing.T) {
	k := newTestKeys(t)
	k.Add(File{ID: "pd-1", Name: "a.txt", CreatedAt: "2026-12-24T01:00:00Z"})
	k.Add(File{ID: "pd-2", Name: "b.txt", CreatedAt: "2026-12-24T02:00:00Z"})
	k.Add(File{ID: "pd-3", Name: "a.txt", CreatedAt: "2026-12-24T03:00:00Z"})

	if f, err := k.Find("pd-2"); err != nil || f.Name != "b.txt" {
		t.Fatalf("find by id: %v %+v", err, f)
	}
	if f, err := k.Find("b.txt"); err != nil || f.ID != "pd-2" {
		t.Fatalf("find by unique name: %v %+v", err, f)
	}
	if _, err := k.Find("a.txt"); err == nil {
		t.Fatal("ambiguous name should fail")
	}
	if _, err := k.Find("missing"); err == nil {
		t.Fatal("missing ref should fail")
	}
	if !k.Remove("pd-2") || len(k.Files) != 2 {
		t.Fatalf("remove: %+v", k.Files)
	}
	if k.Remove("pd-2") {
		t.Fatal("removing twice should report false")
	}
	ordered := k.SortedNewestFirst()
	if ordered[0].ID != "pd-3" || ordered[1].ID != "pd-1" {
		t.Fatalf("order: %+v", ordered)
	}
}

func TestNewID(t *testing.T) {
	now := time.Date(2026, 12, 24, 23, 0, 0, 0, time.UTC)
	id, err := NewID(now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, "pd-20261224-") || len(id) != len("pd-20261224-")+6 {
		t.Fatalf("id shape: %q", id)
	}
	id2, _ := NewID(now)
	if id == id2 {
		t.Fatal("ids must be random")
	}
}

func TestNewKeysStartsEmpty(t *testing.T) {
	k := newTestKeys(t)
	raw, _ := k.Marshal()
	if !strings.Contains(string(raw), `"files": []`) {
		t.Fatalf("empty index must serialize files as []: %s", raw)
	}
	if _, err := k.KeyBytes(); err != nil {
		t.Fatal(err)
	}
}
