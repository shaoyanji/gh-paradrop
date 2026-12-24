package cmd

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/shaoyanji/gh-paradrop/internal/crypto"
	"github.com/shaoyanji/gh-paradrop/internal/guard"
	"github.com/shaoyanji/gh-paradrop/internal/store"
)

func init() {
	var out string
	var force bool
	c := &cobra.Command{
		Use:   "pull <id|name>",
		Short: "Download, decrypt and reassemble a payload",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			w := cmd.OutOrStdout()
			st, err := newClient()
			if err != nil {
				return err
			}
			keys, _, err := st.ReadKeys()
			if err != nil {
				return err
			}
			entry, err := keys.Find(args[0])
			if err != nil {
				return err
			}
			key, err := keys.KeyBytes()
			if err != nil {
				return err
			}
			dest := out
			if dest == "" {
				dest = filepath.Base(entry.Name)
			}
			if fi, statErr := os.Stat(dest); statErr == nil {
				if fi.IsDir() {
					return fmt.Errorf("%s is a directory", dest)
				}
				if !force {
					return fmt.Errorf("refusing to overwrite %s (use --force or -o)", dest)
				}
			}
			rel, err := st.GetRelease(entry.ReleaseTag)
			if err != nil {
				return err
			}
			byName := make(map[string]store.Asset, len(rel.Assets))
			for _, a := range rel.Assets {
				byName[a.Name] = a
			}

			tmp, err := os.CreateTemp(filepath.Dir(dest), ".paradrop-*")
			if err != nil {
				return err
			}
			tmpName := tmp.Name()
			done := false
			defer func() {
				if !done {
					os.Remove(tmpName)
				}
			}()

			var written int64
			for _, cm := range entry.Chunks {
				asset, ok := byName[cm.Asset]
				if !ok {
					tmp.Close()
					return fmt.Errorf("release %s is missing asset %s", entry.ReleaseTag, cm.Asset)
				}
				rc, err := st.OpenAsset(asset.ID)
				if err != nil {
					tmp.Close()
					return err
				}
				decErr := crypto.DecryptChunk(key, rc, tmp, cm)
				rc.Close()
				if decErr != nil {
					tmp.Close()
					return fmt.Errorf("chunk %d (%s): %w", cm.Index, cm.Asset, decErr)
				}
				written += cm.PlainSize
				fmt.Fprintf(w, "chunk %d/%d %s ok (%s)\n", cm.Index+1, len(entry.Chunks), cm.Asset, guard.HumanSize(cm.PlainSize))
			}
			if written != entry.Size {
				tmp.Close()
				return fmt.Errorf("reassembled %d bytes but the payload size is %d", written, entry.Size)
			}
			if err := tmp.Sync(); err != nil {
				tmp.Close()
				return err
			}
			if err := tmp.Close(); err != nil {
				return err
			}
			sha, err := crypto.SHA256File(tmpName)
			if err != nil {
				return err
			}
			if sha != entry.SHA256 {
				return fmt.Errorf("sha256 mismatch: got %s want %s", sha, entry.SHA256)
			}
			if err := os.Chmod(tmpName, 0o644); err != nil {
				return err
			}
			if err := os.Rename(tmpName, dest); err != nil {
				return err
			}
			done = true
			fmt.Fprintf(w, "pulled %s -> %s (%s, sha256 %s)\n", entry.Name, dest, guard.HumanSize(entry.Size), entry.SHA256)
			return nil
		},
	}
	c.Flags().StringVarP(&out, "output", "o", "", "write the payload to this path (default: the payload's base name)")
	c.Flags().BoolVar(&force, "force", false, "overwrite an existing output file")
	rootCmd.AddCommand(c)
}
