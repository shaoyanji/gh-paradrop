package store

import (
	"net/http"
	"testing"

	"github.com/cli/go-gh/v2/pkg/api"
)

func testOptions() Options {
	// Owner + stub clients: New() must not touch the network or the gh auth store.
	return Options{Owner: "o", REST: &api.RESTClient{}, HTTP: http.DefaultClient}
}

func TestRepoNamesDefaultToGhParadrop(t *testing.T) {
	t.Setenv("PARADROP_KEYS_REPO", "")
	t.Setenv("PARADROP_ENC_REPO", "")
	c, err := New(testOptions())
	if err != nil {
		t.Fatal(err)
	}
	if c.KeysRepo != KeysRepoDefault || c.EncRepo != EncRepoDefault {
		t.Fatalf("defaults: keys=%q enc=%q", c.KeysRepo, c.EncRepo)
	}
	if KeysRepoDefault == "paradrop-keys" || EncRepoDefault == "paradrop-encrypted" {
		t.Fatalf("default repo names must not collide with the paradrop.net app: %q %q", KeysRepoDefault, EncRepoDefault)
	}
}

func TestRepoNamesFromEnv(t *testing.T) {
	t.Setenv("PARADROP_KEYS_REPO", "env-keys")
	t.Setenv("PARADROP_ENC_REPO", "env-enc")
	c, err := New(testOptions())
	if err != nil {
		t.Fatal(err)
	}
	if c.KeysRepo != "env-keys" || c.EncRepo != "env-enc" {
		t.Fatalf("env override: keys=%q enc=%q", c.KeysRepo, c.EncRepo)
	}
}

func TestRepoNameFlagBeatsEnv(t *testing.T) {
	t.Setenv("PARADROP_KEYS_REPO", "env-keys")
	t.Setenv("PARADROP_ENC_REPO", "env-enc")
	o := testOptions()
	o.KeysRepo = "flag-keys"
	o.EncRepo = "flag-enc"
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	if c.KeysRepo != "flag-keys" || c.EncRepo != "flag-enc" {
		t.Fatalf("explicit option must win: keys=%q enc=%q", c.KeysRepo, c.EncRepo)
	}
}
