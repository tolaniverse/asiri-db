package main

import (
	"os"

	"github.com/tolaniverse/asiri-db/internal/asiridb"
)

func main() {
	os.Exit(asiridb.Run(os.Args[1:], os.Stdout, os.Stderr))
}
