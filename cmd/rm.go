package cmd

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/shaoyanji/gh-paradrop/internal/guard"
	"github.com/shaoyanji/gh-paradrop/internal/store"
)

func init() {
	var yes, dryRun bool
	c := &cobra.Command{
		Use:   "rm <id>",
		Short: "Delete a payload: its release (with chunk assets) and its keys.json entry",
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
			if !yes && !dryRun {
				return fmt.Errorf("refusing to remove %s (%s) without --yes", entry.ID, entry.Name)
			}
			if dryRun {
				guard.DryRun(w, "would delete release %s (id %d) with %d asset(s) from %s/%s and drop %s from keys.json",
					entry.ReleaseTag, entry.ReleaseID, len(entry.Chunks), st.Owner, store.EncRepo, entry.ID)
				return nil
			}
			if err := st.DeleteRelease(entry.ReleaseID); err != nil {
				return fmt.Errorf("delete release %s: %w", entry.ReleaseTag, err)
			}
			if err := st.UpdateKeys(func(k *store.Keys) error { k.Remove(entry.ID); return nil }); err != nil {
				return fmt.Errorf("remove %s from keys.json: %w", entry.ID, err)
			}
			fmt.Fprintf(w, "removed %s (%s)\n", entry.ID, entry.Name)
			return nil
		},
	}
	c.Flags().BoolVar(&yes, "yes", false, "confirm the deletion")
	c.Flags().BoolVar(&dryRun, "dry-run", false, "print what would be deleted without touching GitHub")
	rootCmd.AddCommand(c)
}
