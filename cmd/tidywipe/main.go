// Command tidywipe is the TidyWipe server agent and CLI for Linux.
package main

import (
	"os"

	"github.com/hosseinSh1379/tiywipe-server-agent/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
