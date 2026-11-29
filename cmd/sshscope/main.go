package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"sshscope/internal/buildinfo"
	"sshscope/internal/cli"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return cli.Run(ctx, os.Args[1:], buildinfo.Version(), os.Stdout, os.Stderr)
}
