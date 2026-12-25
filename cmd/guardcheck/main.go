package main

import (
	"os"

	"github.com/Cole-Z/guardcheck/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:]))
}
