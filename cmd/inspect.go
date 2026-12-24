package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/shaoyanji/gh-paradrop/internal/guard"
	"github.com/shaoyanji/gh-paradrop/internal/store"
)

func init() {
	var asJSON bool
	c := &cobra.Command{
		Use:   "inspect <id|name>",
		Short: "Show a payload's metadata and chunk layout",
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
			if asJSON {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				return enc.Encode(entry)
			}
			fmt.Fprintf(w, "id         %s\n", entry.ID)
			fmt.Fprintf(w, "name       %s\n", entry.Name)
			fmt.Fprintf(w, "size       %s (%d bytes)\n", guard.HumanSize(entry.Size), entry.Size)
			fmt.Fprintf(w, "sha256     %s\n", entry.SHA256)
			fmt.Fprintf(w, "chunk size %s (%d bytes)\n", guard.HumanSize(entry.ChunkSize), entry.ChunkSize)
			fmt.Fprintf(w, "chunks     %d\n", len(entry.Chunks))
			fmt.Fprintf(w, "created    %s\n", entry.CreatedAt)
			fmt.Fprintf(w, "release    %s (id %d) in %s/%s\n", entry.ReleaseTag, entry.ReleaseID, st.Owner, store.EncRepo)
			for _, cm := range entry.Chunks {
				fmt.Fprintf(w, "  chunk %d  asset=%s  plain=%s  cipher=%s  segments=%d  sha256=%s\n",
					cm.Index, cm.Asset, guard.HumanSize(cm.PlainSize), guard.HumanSize(cm.CipherSize), cm.Segments, cm.PlainSHA256)
			}
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print the entry as JSON")
	rootCmd.AddCommand(c)
}
