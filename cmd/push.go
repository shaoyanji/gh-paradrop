package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/shaoyanji/gh-paradrop/internal/crypto"
	"github.com/shaoyanji/gh-paradrop/internal/guard"
	"github.com/shaoyanji/gh-paradrop/internal/store"
)

func init() {
	var chunkSize int64
	var dryRun bool
	c := &cobra.Command{
		Use:   "push <file>",
		Short: "Encrypt a file locally and upload it as chunked release assets",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			w := cmd.OutOrStdout()
			path := args[0]
			fi, err := os.Stat(path)
			if err != nil {
				return err
			}
			if fi.IsDir() {
				return fmt.Errorf("%s is a directory: push takes a file", path)
			}
			if err := guard.ValidatePush(fi.Size(), chunkSize); err != nil {
				return err
			}
			chunks := crypto.ChunkRanges(fi.Size(), chunkSize)
			if dryRun {
				guard.DryRun(w, "would encrypt %s (%s) locally with AES-256-GCM into %d chunk(s) of %s, upload each as a release asset in %s/%s, and index it in keys.json",
					path, guard.HumanSize(fi.Size()), len(chunks), guard.HumanSize(chunkSize), "<owner>", store.EncRepo)
				for _, r := range chunks {
					guard.DryRun(w, "chunk %d: bytes %d..%d (%s)", r.Index, r.Offset, r.Offset+r.Length-1, guard.HumanSize(r.Length))
				}
				return nil
			}

			st, err := newClient()
			if err != nil {
				return err
			}
			keys, _, err := st.ReadKeys()
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("keys.json is missing in %s/%s — run `gh paradrop init --create` first", st.Owner, store.KeysRepo)
			}
			if err != nil {
				return err
			}
			key, err := keys.KeyBytes()
			if err != nil {
				return err
			}
			now := time.Now().UTC()
			id, err := store.NewID(now)
			if err != nil {
				return err
			}
			rel, err := st.CreateRelease(id, id, fmt.Sprintf("paradrop payload %s (%s)", filepath.Base(path), id))
			if err != nil {
				return fmt.Errorf("create release %s: %w", id, err)
			}
			cleanup := func() { _ = st.DeleteRelease(rel.ID) }

			f, err := os.Open(path)
			if err != nil {
				cleanup()
				return err
			}
			defer f.Close()

			metas := make([]crypto.ChunkMeta, 0, len(chunks))
			for _, r := range chunks {
				tmp, err := os.CreateTemp("", "paradrop-chunk-*")
				if err != nil {
					cleanup()
					return err
				}
				tmpName := tmp.Name()
				cm, err := crypto.EncryptChunk(key, io.NewSectionReader(f, r.Offset, r.Length), tmp, r.Index)
				if err == nil {
					err = tmp.Sync()
				}
				if cerr := tmp.Close(); err == nil {
					err = cerr
				}
				if err != nil {
					os.Remove(tmpName)
					cleanup()
					return fmt.Errorf("encrypt chunk %d: %w", r.Index, err)
				}
				cm.Asset = fmt.Sprintf("%s-%04d.pdp", id, r.Index)
				_, uerr := st.UploadAsset(rel, cm.Asset, tmpName)
				os.Remove(tmpName)
				if uerr != nil {
					cleanup()
					return fmt.Errorf("upload chunk %d: %w", r.Index, uerr)
				}
				fmt.Fprintf(w, "chunk %d/%d %s %s -> %s\n", r.Index+1, len(chunks), cm.Asset, guard.HumanSize(r.Length), guard.HumanSize(cm.CipherSize))
				metas = append(metas, cm)
			}

			sha, err := crypto.SHA256File(path)
			if err != nil {
				cleanup()
				return err
			}
			entry := store.File{
				ID:         id,
				Name:       filepath.Base(path),
				Size:       fi.Size(),
				SHA256:     sha,
				ChunkSize:  chunkSize,
				CreatedAt:  now.Format(time.RFC3339),
				Chunks:     metas,
				ReleaseID:  rel.ID,
				ReleaseTag: id,
			}
			if err := st.UpdateKeys(func(k *store.Keys) error { k.Add(entry); return nil }); err != nil {
				cleanup()
				return fmt.Errorf("index payload %s in keys.json failed (release removed): %w", id, err)
			}
			fmt.Fprintf(w, "pushed %s id=%s size=%s chunks=%d\n", entry.Name, id, guard.HumanSize(entry.Size), len(metas))
			return nil
		},
	}
	c.Flags().Int64Var(&chunkSize, "chunk-size", crypto.DefaultChunkSize, "plaintext bytes per chunk (default 500 MiB)")
	c.Flags().BoolVar(&dryRun, "dry-run", false, "print the plan without encrypting or uploading")
	rootCmd.AddCommand(c)
}
