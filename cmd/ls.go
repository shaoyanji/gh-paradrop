package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/shaoyanji/gh-paradrop/internal/guard"
	"github.com/shaoyanji/gh-paradrop/internal/store"
)

func init() {
	var asJSON bool
	c := &cobra.Command{
		Use:   "ls",
		Short: "List pushed payloads",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			w := cmd.OutOrStdout()
			st, err := newClient()
			if err != nil {
				return err
			}
			keys, _, err := st.ReadKeys()
			if errors.Is(err, store.ErrNotFound) {
				fmt.Fprintln(w, "no payloads yet (keys.json missing: run `gh paradrop init --create`)")
				return nil
			}
			if err != nil {
				return err
			}
			files := keys.SortedNewestFirst()
			if asJSON {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				return enc.Encode(files)
			}
			if len(files) == 0 {
				fmt.Fprintln(w, "no payloads")
				return nil
			}
			tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tNAME\tSIZE\tCHUNKS\tCREATED")
			for _, f := range files {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", f.ID, f.Name, guard.HumanSize(f.Size), len(f.Chunks), f.CreatedAt)
			}
			return tw.Flush()
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print the payload entries as JSON")
	rootCmd.AddCommand(c)
}
