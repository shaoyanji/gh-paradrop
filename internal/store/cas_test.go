package store

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/cli/go-gh/v2/pkg/api"
	"github.com/shaoyanji/gh-paradrop/internal/crypto"
)

// fakeGitHub is a RoundTripper that serves just the Contents API endpoints
// UpdateKeys uses, so the optimistic-locking retry can be tested offline.
type fakeGitHub struct {
	mu           sync.Mutex
	content      []byte
	sha          string
	puts         int
	conflictOnce bool
}

func (f *fakeGitHub) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	jsonResp := func(status int, v any) *http.Response {
		b, _ := json.Marshal(v)
		return &http.Response{
			StatusCode: status,
			Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(string(b))),
			Request:    req,
		}
	}
	switch {
	case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/contents/keys.json"):
		return jsonResp(200, map[string]any{
			"content":  base64.StdEncoding.EncodeToString(f.content),
			"encoding": "base64",
			"sha":      f.sha,
		}), nil
	case req.Method == http.MethodPut && strings.HasSuffix(req.URL.Path, "/contents/keys.json"):
		f.puts++
		var p struct {
			Content string `json:"content"`
			SHA     string `json:"sha"`
		}
		_ = json.NewDecoder(req.Body).Decode(&p)
		if f.conflictOnce {
			// Another writer moved the file between our read and our PUT.
			f.conflictOnce = false
			f.sha = "sha-2"
			return jsonResp(409, map[string]any{"message": "sha does not match"}), nil
		}
		if p.SHA != f.sha {
			return jsonResp(409, map[string]any{"message": "sha does not match"}), nil
		}
		decoded, err := base64.StdEncoding.DecodeString(p.Content)
		if err != nil {
			return jsonResp(422, map[string]any{"message": "content is not valid base64"}), nil
		}
		f.content = decoded
		f.sha = fmt.Sprintf("sha-%d", f.puts)
		return jsonResp(200, map[string]any{"content": map[string]any{"sha": f.sha}}), nil
	default:
		return jsonResp(404, map[string]any{"message": "not found"}), nil
	}
}

func newFakeClient(t *testing.T, fake *fakeGitHub) *Client {
	t.Helper()
	rest, err := api.NewRESTClient(api.ClientOptions{
		APIHost:   "api.github.com",
		AuthToken: "test-token",
		Transport: fake,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Client{Owner: "o", REST: rest, HTTP: http.DefaultClient, MaxRetries: 4, Out: io.Discard}
}

func TestUpdateKeysRetriesOn409(t *testing.T) {
	key, _ := crypto.NewKey()
	raw, _ := NewKeys(key).Marshal()
	fake := &fakeGitHub{content: raw, sha: "sha-1", conflictOnce: true}
	c := newFakeClient(t, fake)

	err := c.UpdateKeys(func(k *Keys) error {
		k.Add(File{ID: "pd-20261224-aaaaaa", Name: "hello.txt", Size: 3, CreatedAt: "2026-12-24T00:00:00Z"})
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateKeys: %v", err)
	}
	if fake.puts != 2 {
		t.Fatalf("want 2 PUT attempts (one 409 then retry), got %d", fake.puts)
	}
	got, sha, err := c.ReadKeys()
	if err != nil {
		t.Fatalf("ReadKeys after update: %v", err)
	}
	if sha == "" {
		t.Fatal("ReadKeys returned an empty sha after the retry")
	}
	if len(got.Files) != 1 || got.Files[0].ID != "pd-20261224-aaaaaa" {
		t.Fatalf("mutation lost after retry: %+v", got.Files)
	}
}

func TestUpdateKeysFailsFastOnNonConflict(t *testing.T) {
	rest, err := api.NewRESTClient(api.ClientOptions{
		APIHost:   "api.github.com",
		AuthToken: "test-token",
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 403, Status: "403 Forbidden", Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"message":"forbidden"}`)), Request: r}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{Owner: "o", REST: rest, HTTP: http.DefaultClient, MaxRetries: 4, Out: io.Discard}
	err = c.UpdateKeys(func(k *Keys) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("want the 403 surfaced without retries, got %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
