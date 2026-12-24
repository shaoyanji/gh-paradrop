package main

import (
	"fmt"
	"os"

	"github.com/shaoyanji/gh-paradrop/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
