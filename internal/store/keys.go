package store

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/shaoyanji/gh-paradrop/internal/crypto"
)

const (
	// KeysRepoDefault is the private repo that holds keys.json (the AES key +
	// payload index). It is named gh-paradrop-* so it never collides with the
	// paradrop.net app's paradrop-keys repo. Override with PARADROP_KEYS_REPO or
	// --keys-repo.
	KeysRepoDefault = "gh-paradrop-keys"
	// EncRepoDefault is the private repo that holds the encrypted chunks as
	// release assets. Override with PARADROP_ENC_REPO or --enc-repo.
	EncRepoDefault = "gh-paradrop-encrypted"
	// KeysPath is the path of the index document inside KeysRepo.
	KeysPath = "keys.json"
	// KeysVersion is the schema version written to keys.json.
	KeysVersion = 1
)

// ErrNotFound is returned when an entry (or keys.json) does not exist.
var ErrNotFound = errors.New("not found")

// Keys is the document stored in keys.json inside the private keys repo: the
// base64 AES-256 payload key plus one entry per pushed payload.
type Keys struct {
	Version int    `json:"version"`
	Key     string `json:"key"`
	Files   []File `json:"files"`
}

// File is one pushed payload: where its chunks live and how to verify them.
type File struct {
	ID         string             `json:"id"`
	Name       string             `json:"name"`
	Size       int64              `json:"size"`
	SHA256     string             `json:"sha256"`
	ChunkSize  int64              `json:"chunk_size"`
	CreatedAt  string             `json:"created_at"`
	Chunks     []crypto.ChunkMeta `json:"chunks"`
	ReleaseID  int64              `json:"release_id"`
	ReleaseTag string             `json:"release_tag"`
}

// NewKeys builds a fresh index around a 32-byte key.
func NewKeys(key []byte) *Keys {
	return &Keys{Version: KeysVersion, Key: base64.StdEncoding.EncodeToString(key), Files: []File{}}
}

// KeyBytes decodes the AES key from the index.
func (k *Keys) KeyBytes() ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(k.Key)
	if err != nil {
		return nil, fmt.Errorf("keys.json key is not base64: %w", err)
	}
	if len(b) != crypto.KeySize {
		return nil, fmt.Errorf("keys.json key is %d bytes, want %d", len(b), crypto.KeySize)
	}
	return b, nil
}

// Marshal renders the index as indented JSON with a trailing newline.
func (k *Keys) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ParseKeys validates and decodes a keys.json document.
func ParseKeys(b []byte) (*Keys, error) {
	var k Keys
	if err := json.Unmarshal(b, &k); err != nil {
		return nil, fmt.Errorf("keys.json is not valid JSON: %w", err)
	}
	if k.Version != KeysVersion {
		return nil, fmt.Errorf("keys.json version %d is not supported (want %d)", k.Version, KeysVersion)
	}
	if _, err := k.KeyBytes(); err != nil {
		return nil, err
	}
	if k.Files == nil {
		k.Files = []File{}
	}
	return &k, nil
}

// Find resolves a reference by exact ID, else by name (ambiguous names fail).
func (k *Keys) Find(ref string) (*File, error) {
	for i := range k.Files {
		if k.Files[i].ID == ref {
			return &k.Files[i], nil
		}
	}
	var matches []int
	for i := range k.Files {
		if k.Files[i].Name == ref {
			matches = append(matches, i)
		}
	}
	switch len(matches) {
	case 0:
		return nil, fmt.Errorf("no payload matches %q: %w", ref, ErrNotFound)
	case 1:
		return &k.Files[matches[0]], nil
	default:
		ids := make([]string, 0, len(matches))
		for _, i := range matches {
			ids = append(ids, k.Files[i].ID)
		}
		return nil, fmt.Errorf("%q matches %d payloads (%v); pass an id", ref, len(matches), ids)
	}
}

// Add appends a payload entry.
func (k *Keys) Add(f File) {
	k.Files = append(k.Files, f)
}

// Remove deletes the entry with this ID; it reports whether anything was removed.
func (k *Keys) Remove(id string) bool {
	for i := range k.Files {
		if k.Files[i].ID == id {
			k.Files = append(k.Files[:i], k.Files[i+1:]...)
			return true
		}
	}
	return false
}

// SortedNewestFirst returns the entries ordered by CreatedAt (newest first).
func (k *Keys) SortedNewestFirst() []File {
	out := append([]File(nil), k.Files...)
	sort.SliceStable(out, func(a, b int) bool { return out[a].CreatedAt > out[b].CreatedAt })
	return out
}

// NewID makes a payload id usable as a release tag: pd-YYYYMMDD-<6 hex>.
func NewID(now time.Time) (string, error) {
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("pd-%s-%s", now.UTC().Format("20060102"), hex.EncodeToString(b[:])), nil
}
