// Package store talks to GitHub: metadata and releases through go-gh's
// RESTClient, encrypted chunk uploads through the authenticated HTTPClient
// (uploads.github.com), and keys.json through the Contents API with SHA-based
// optimistic locking (a 409 Conflict means another writer moved the file:
// re-read, re-apply the mutation, retry).
package store

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/cli/go-gh/v2/pkg/api"
	"github.com/cli/go-gh/v2/pkg/auth"
)

// Options configures a Client. Zero values pick the go-gh defaults (the
// current gh auth token and the authenticated for github.com).
type Options struct {
	Owner      string
	KeysRepo   string
	EncRepo    string
	Out        io.Writer
	REST       *api.RESTClient
	HTTP       *http.Client
	Token      string
	MaxRetries int
}

// Client is the GitHub-facing half of paradrop.
type Client struct {
	Owner      string
	KeysRepo   string
	EncRepo    string
	Out        io.Writer
	REST       *api.RESTClient
	HTTP       *http.Client
	Token      string
	MaxRetries int
}

// New resolves the owner (current gh login unless given), the REST client and
// the authenticated HTTP client.
func New(opts Options) (*Client, error) {
	c := &Client{
		Owner:      opts.Owner,
		KeysRepo:   firstNonEmpty(opts.KeysRepo, os.Getenv("PARADROP_KEYS_REPO"), KeysRepoDefault),
		EncRepo:    firstNonEmpty(opts.EncRepo, os.Getenv("PARADROP_ENC_REPO"), EncRepoDefault),
		Out:        opts.Out,
		REST:       opts.REST,
		HTTP:       opts.HTTP,
		Token:      opts.Token,
		MaxRetries: opts.MaxRetries,
	}
	if c.Out == nil {
		c.Out = io.Discard
	}
	if c.MaxRetries <= 0 {
		c.MaxRetries = 5
	}
	host, _ := auth.DefaultHost()
	if c.Token == "" {
		c.Token, _ = auth.TokenForHost(host)
	}
	if c.REST == nil {
		rest, err := api.DefaultRESTClient()
		if err != nil {
			return nil, err
		}
		c.REST = rest
	}
	if c.HTTP == nil {
		hc, err := api.DefaultHTTPClient()
		if err != nil {
			return nil, err
		}
		c.HTTP = hc
	}
	if c.Owner == "" {
		var u struct {
			Login string `json:"login"`
		}
		if err := c.REST.Get("user", &u); err != nil {
			return nil, fmt.Errorf("resolve current GitHub login: %w", err)
		}
		if u.Login == "" {
			return nil, errors.New("could not determine the GitHub login of the current auth")
		}
		c.Owner = u.Login
	}
	return c, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func (c *Client) repoPath(repo, rest string) string {
	p := fmt.Sprintf("repos/%s/%s", c.Owner, repo)
	if rest != "" {
		p += "/" + rest
	}
	return p
}

func isHTTPStatus(err error, codes ...int) bool {
	var he *api.HTTPError
	if errors.As(err, &he) {
		for _, code := range codes {
			if he.StatusCode == code {
				return true
			}
		}
	}
	return false
}

func isConflict(err error) bool {
	var he *api.HTTPError
	if !errors.As(err, &he) {
		return false
	}
	if he.StatusCode == http.StatusConflict {
		return true
	}
	return he.StatusCode == http.StatusUnprocessableEntity && strings.Contains(strings.ToLower(he.Message), "sha")
}

// RepoExists reports whether <owner>/<name> exists.
func (c *Client) RepoExists(name string) (bool, error) {
	var out map[string]any
	if err := c.REST.Get(c.repoPath(name, ""), &out); err != nil {
		if isHTTPStatus(err, 404) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (c *Client) createRepo(name, desc string) error {
	payload := map[string]any{"name": name, "private": true, "description": desc, "auto_init": true}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var out struct {
		FullName string `json:"full_name"`
	}
	return c.REST.Post("user/repos", bytes.NewReader(b), &out)
}

// EnsureRepos verifies the private keys/encrypted repos exist, creating them
// (private, with an initial README commit) when create is true.
func (c *Client) EnsureRepos(create bool) (created []string, err error) {
	for _, r := range []struct{ name, desc string }{
		{c.KeysRepo, "gh-paradrop: AES-256-GCM key + payload index (private)"},
		{c.EncRepo, "gh-paradrop: encrypted chunk release assets (private)"},
	} {
		ok, err := c.RepoExists(r.name)
		if err != nil {
			return created, err
		}
		if ok {
			continue
		}
		if !create {
			return created, fmt.Errorf("private repository %s/%s is missing — run `gh paradrop init --create`", c.Owner, r.name)
		}
		if err := c.createRepo(r.name, r.desc); err != nil {
			return created, fmt.Errorf("create %s/%s: %w", c.Owner, r.name, err)
		}
		created = append(created, r.name)
	}
	return created, nil
}

type contentsResp struct {
	Content  string `json:"content"`
	Encoding string `json:"encoding"`
	SHA      string `json:"sha"`
}

// ReadKeys loads keys.json and its blob SHA (the optimistic-lock token).
func (c *Client) ReadKeys() (*Keys, string, error) {
	var cr contentsResp
	if err := c.REST.Get(c.repoPath(c.KeysRepo, "contents/"+KeysPath), &cr); err != nil {
		if isHTTPStatus(err, 404) {
			return nil, "", ErrNotFound
		}
		return nil, "", err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(cr.Content, "\n", ""))
	if err != nil {
		return nil, "", fmt.Errorf("decode keys.json: %w", err)
	}
	k, err := ParseKeys(raw)
	if err != nil {
		return nil, "", err
	}
	return k, cr.SHA, nil
}

// CreateKeys writes a brand new keys.json (no SHA: the file must not exist).
func (c *Client) CreateKeys(k *Keys) error {
	body, err := k.Marshal()
	if err != nil {
		return err
	}
	payload := map[string]any{
		"message": "gh-paradrop: initialize keys.json",
		"content": base64.StdEncoding.EncodeToString(body),
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var out map[string]any
	err = c.REST.Put(c.repoPath(c.KeysRepo, "contents/"+KeysPath), bytes.NewReader(b), &out)
	if isConflict(err) {
		return nil // another init won the race; callers re-read
	}
	return err
}

// UpdateKeys applies fn to keys.json under SHA-based optimistic locking: read
// the file + SHA, mutate, PUT with the SHA; on 409 Conflict re-read and retry.
func (c *Client) UpdateKeys(fn func(*Keys) error) error {
	var lastErr error
	for attempt := 0; attempt < c.MaxRetries; attempt++ {
		keys, sha, err := c.ReadKeys()
		if err != nil {
			return err
		}
		if err := fn(keys); err != nil {
			return err
		}
		body, err := keys.Marshal()
		if err != nil {
			return err
		}
		payload := map[string]any{
			"message": "gh-paradrop: update keys.json",
			"content": base64.StdEncoding.EncodeToString(body),
			"sha":     sha,
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		var out map[string]any
		err = c.REST.Put(c.repoPath(c.KeysRepo, "contents/"+KeysPath), bytes.NewReader(b), &out)
		if err == nil {
			return nil
		}
		if !isConflict(err) {
			return err
		}
		lastErr = err
		time.Sleep(time.Duration(attempt+1) * 100 * time.Millisecond)
	}
	return fmt.Errorf("keys.json update conflicted %d times (concurrent writers): %w", c.MaxRetries, lastErr)
}

// Asset is a release asset (one encrypted chunk).
type Asset struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Size int64  `json:"size"`
	URL  string `json:"url"`
}

// Release is a release in the encrypted repo (one per pushed payload).
type Release struct {
	ID        int64   `json:"id"`
	TagName   string  `json:"tag_name"`
	UploadURL string  `json:"upload_url"`
	Assets    []Asset `json:"assets"`
}

// CreateRelease opens a prerelease for one payload (tag = payload id).
func (c *Client) CreateRelease(tag, title, body string) (*Release, error) {
	payload := map[string]any{
		"tag_name":   tag,
		"name":       title,
		"body":       body,
		"draft":      false,
		"prerelease": true,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	var rel Release
	if err := c.REST.Post(c.repoPath(c.EncRepo, "releases"), bytes.NewReader(b), &rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

// GetRelease fetches a release (with its assets) by tag.
func (c *Client) GetRelease(tag string) (*Release, error) {
	var rel Release
	if err := c.REST.Get(c.repoPath(c.EncRepo, "releases/tags/"+url.PathEscape(tag)), &rel); err != nil {
		if isHTTPStatus(err, 404) {
			return nil, fmt.Errorf("release %s: %w", tag, ErrNotFound)
		}
		return nil, err
	}
	return &rel, nil
}

// DeleteRelease removes a release (and its assets); a missing release is fine.
func (c *Client) DeleteRelease(id int64) error {
	if err := c.REST.Delete(fmt.Sprintf("repos/%s/%s/releases/%d", c.Owner, c.EncRepo, id), nil); err != nil {
		if isHTTPStatus(err, 404) {
			return nil
		}
		return err
	}
	return nil
}

// UploadAsset streams one encrypted chunk file to uploads.github.com as a
// release asset through the authenticated HTTP client. The body is the open
// file with a known Content-Length, so nothing is buffered in memory.
func (c *Client) UploadAsset(rel *Release, name, path string) (Asset, error) {
	f, err := os.Open(path)
	if err != nil {
		return Asset{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return Asset{}, err
	}
	base := rel.UploadURL
	if i := strings.Index(base, "{"); i >= 0 {
		base = base[:i]
	}
	u := base + "?name=" + url.QueryEscape(name)
	req, err := http.NewRequest(http.MethodPost, u, f)
	if err != nil {
		return Asset{}, err
	}
	req.ContentLength = fi.Size()
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return Asset{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return Asset{}, fmt.Errorf("upload %s: %s: %s", name, resp.Status, strings.TrimSpace(string(msg)))
	}
	var out Asset
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return Asset{}, fmt.Errorf("upload %s: decode response: %w", name, err)
	}
	return out, nil
}

// OpenAsset opens a release asset for streaming download. The caller closes it.
func (c *Client) OpenAsset(id int64) (io.ReadCloser, error) {
	u := fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/assets/%d", c.Owner, c.EncRepo, id)
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/octet-stream")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		resp.Body.Close()
		return nil, fmt.Errorf("asset %d: %s", id, resp.Status)
	}
	return resp.Body, nil
}
