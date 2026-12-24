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

var rootCmd = &cobra.Command{
	Use:   "paradrop",
	Short: "Encrypted direct-to-GitHub large-file drops",
	Long: `gh paradrop pushes large files straight to GitHub: the file is chunked and
encrypted locally with AES-256-GCM, the encrypted chunks are uploaded as release
assets in the private paradrop-encrypted repository, and the key plus a payload
index live in keys.json in the private paradrop-keys repository.

Nothing is ever uploaded in plaintext. The key never leaves keys.json.`,
	Version:       version,
	SilenceUsage:  true,
	SilenceErrors: true,
}

func init() {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		rootCmd.Version = info.Main.Version
	}
}

// Execute runs the root command.
func Execute() error { return rootCmd.Execute() }

func newClient() (*store.Client, error) {
	return store.New(store.Options{Out: os.Stdout})
}
