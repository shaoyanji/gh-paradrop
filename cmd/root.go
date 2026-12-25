// Package cmd defines the gh-paradrop command surface (invoked as
// `gh paradrop <command>`).
package cmd

import (
	"os"
	"runtime/debug"

	"github.com/spf13/cobra"

	"github.com/shaoyanji/gh-paradrop/internal/store"
)

var version = "dev"

// Repository names: gh-paradrop's own private repos, kept apart from the
// paradrop.net app's paradrop-keys/paradrop-encrypted. Overridable per call
// (--keys-repo/--enc-repo) or by env (PARADROP_KEYS_REPO/PARADROP_ENC_REPO).
var (
	flagKeysRepo string
	flagEncRepo  string
)

var rootCmd = &cobra.Command{
	Use:   "paradrop",
	Short: "Encrypted direct-to-GitHub large-file drops",
	Long: `gh paradrop pushes large files straight to GitHub: the file is chunked and
encrypted locally with AES-256-GCM, the encrypted chunks are uploaded as release
assets in the private gh-paradrop-encrypted repository, and the key plus a payload
index live in keys.json in the private gh-paradrop-keys repository.

Nothing is ever uploaded in plaintext. The key never leaves keys.json.`,
	Version:       version,
	SilenceUsage:  true,
	SilenceErrors: true,
}

func init() {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		rootCmd.Version = info.Main.Version
	}
	rootCmd.PersistentFlags().StringVar(&flagKeysRepo, "keys-repo", "", "private repo holding keys.json (default "+store.KeysRepoDefault+", or $PARADROP_KEYS_REPO)")
	rootCmd.PersistentFlags().StringVar(&flagEncRepo, "enc-repo", "", "private repo holding the encrypted chunks (default "+store.EncRepoDefault+", or $PARADROP_ENC_REPO)")
}

// Execute runs the root command.
func Execute() error { return rootCmd.Execute() }

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// encRepoName resolves the enc repo before a client exists (the --dry-run path
// prints it).
func encRepoName() string {
	return firstNonEmpty(flagEncRepo, os.Getenv("PARADROP_ENC_REPO"), store.EncRepoDefault)
}

func newClient() (*store.Client, error) {
	return store.New(store.Options{Out: os.Stdout, KeysRepo: flagKeysRepo, EncRepo: flagEncRepo})
}
