package cmd

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/shaoyanji/gh-paradrop/internal/crypto"
	"github.com/shaoyanji/gh-paradrop/internal/guard"
	"github.com/shaoyanji/gh-paradrop/internal/store"
)

func init() {
	var create, dryRun bool
	c := &cobra.Command{
		Use:   "init",
		Short: "Verify (with --create: create) the private paradrop repos and keys.json",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			w := cmd.OutOrStdout()
			st, err := newClient()
			if err != nil {
				return err
			}
			if dryRun {
				for _, name := range []string{st.KeysRepo, st.EncRepo} {
					ok, err := st.RepoExists(name)
					if err != nil {
						return err
					}
					if ok {
						fmt.Fprintf(w, "ok: %s/%s exists\n", st.Owner, name)
						continue
					}
					if create {
						guard.DryRun(w, "would create private repository %s/%s", st.Owner, name)
					} else {
						guard.DryRun(w, "would fail: %s/%s is missing (needs --create)", st.Owner, name)
					}
				}
				if _, _, err := st.ReadKeys(); errors.Is(err, store.ErrNotFound) {
					guard.DryRun(w, "would write keys.json with a new %d-byte AES-256 key", crypto.KeySize)
				} else if err != nil {
					return err
				} else {
					fmt.Fprintln(w, "ok: keys.json exists")
				}
				return nil
			}

			created, err := st.EnsureRepos(create)
			if err != nil {
				return err
			}
			for _, r := range created {
				fmt.Fprintf(w, "created private repository %s/%s\n", st.Owner, r)
			}
			if _, _, err := st.ReadKeys(); errors.Is(err, store.ErrNotFound) {
				key, err := crypto.NewKey()
				if err != nil {
					return err
				}
				if err := st.CreateKeys(store.NewKeys(key)); err != nil {
					return fmt.Errorf("write keys.json: %w", err)
				}
				fmt.Fprintf(w, "created keys.json with a fresh %d-byte AES-256 key\n", crypto.KeySize)
			} else if err != nil {
				return err
			}
			keys, _, err := st.ReadKeys()
			if err != nil {
				return err
			}
			fmt.Fprintf(w, "paradrop ready: keys=%s/%s encrypted=%s/%s payloads=%d\n",
				st.Owner, st.KeysRepo, st.Owner, st.EncRepo, len(keys.Files))
			return nil
		},
	}
	c.Flags().BoolVar(&create, "create", false, "create the private "+store.KeysRepoDefault+" / "+store.EncRepoDefault+" repositories if missing")
	c.Flags().BoolVar(&dryRun, "dry-run", false, "print the plan without touching GitHub")
	rootCmd.AddCommand(c)
}
