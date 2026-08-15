// Command constellation reports what is deployed on a server: sites, runtimes,
// databases and the services behind them.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/brian0h3c/constellation/internal/collect"
	"github.com/brian0h3c/constellation/internal/server"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch os.Args[1] {
	case "serve":
		if err := serve(ctx, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "collect":
		if err := dump(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	case "version", "-v", "--version":
		fmt.Println("constellation", version)
	default:
		usage()
		os.Exit(2)
	}
}

func serve(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := flags.String("listen", "127.0.0.1:8787", "address to listen on")
	interval := flags.Duration("interval", 5*time.Minute, "how often to refresh the inventory")
	username := flags.String("username", "", "basic auth username (empty disables auth)")
	password := flags.String("password", "", "basic auth password")
	if err := flags.Parse(args); err != nil {
		return err
	}

	// Credentials are safer in the environment than in a process listing.
	user, pass := *username, *password
	if value := os.Getenv("CONSTELLATION_USERNAME"); value != "" {
		user = value
	}
	if value := os.Getenv("CONSTELLATION_PASSWORD"); value != "" {
		pass = value
	}
	if user != "" && pass == "" {
		return fmt.Errorf("a username was given without a password")
	}

	return server.New(server.Options{
		Listen:   *listen,
		Interval: *interval,
		Username: user,
		Password: pass,
	}).Run(ctx)
}

func dump(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(collect.Run(ctx))
}

func usage() {
	fmt.Fprint(os.Stderr, `constellation - see what is deployed on a server

Usage:
  constellation serve [flags]   Run the dashboard
  constellation collect         Print the inventory as JSON
  constellation version         Print the version

Serve flags:
  -listen    address to listen on (default 127.0.0.1:8787)
  -interval  inventory refresh interval (default 5m)
  -username  basic auth username, or CONSTELLATION_USERNAME
  -password  basic auth password, or CONSTELLATION_PASSWORD
`)
}
