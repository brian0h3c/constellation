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
	"strings"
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
	oidcIssuer := flags.String("oidc-issuer", "", "OpenID Connect issuer")
	oidcClientID := flags.String("oidc-client-id", "", "OpenID Connect client id")
	oidcAdminSubject := flags.String("oidc-admin-subject", "", "only OpenID Connect subject allowed to sign in")
	oidcRedirectURL := flags.String("oidc-redirect-url", "", "exact public OpenID Connect callback URL")
	allow := flags.String("allow", "", "comma separated capabilities: data, files, updates")
	roots := flags.String("file-roots", "", "comma separated folders the file browser may open")
	audit := flags.String("audit-log", "/var/log/constellation/audit.log", "where to record changes")
	if err := flags.Parse(args); err != nil {
		return err
	}

	// The client secret is read only from the environment, never a flag, because
	// flags are visible in the process list.
	oidcOptions := server.OIDCOptions{
		Issuer:       envOrValue("CONSTELLATION_OIDC_ISSUER", *oidcIssuer),
		ClientID:     envOrValue("CONSTELLATION_OIDC_CLIENT_ID", *oidcClientID),
		ClientSecret: os.Getenv("CONSTELLATION_OIDC_CLIENT_SECRET"),
		AdminSubject: envOrValue("CONSTELLATION_OIDC_ADMIN_SUBJECT", *oidcAdminSubject),
		RedirectURL:  envOrValue("CONSTELLATION_OIDC_REDIRECT_URL", *oidcRedirectURL),
	}

	enabled := *allow
	if value := os.Getenv("CONSTELLATION_ALLOW"); value != "" {
		enabled = value
	}
	capabilities, err := parseCapabilities(enabled)
	if err != nil {
		return err
	}

	options := server.Options{
		Listen:       *listen,
		Interval:     *interval,
		OIDC:         oidcOptions,
		AllowData:    capabilities["data"],
		AllowFiles:   capabilities["files"],
		AllowUpdates: capabilities["updates"],
		AuditPath:    *audit,
	}
	if *roots != "" {
		for _, root := range strings.Split(*roots, ",") {
			if trimmed := strings.TrimSpace(root); trimmed != "" {
				options.FileRoots = append(options.FileRoots, trimmed)
			}
		}
	}

	return server.New(options).Run(ctx)
}

func envOrValue(name, value string) string {
	if configured := os.Getenv(name); configured != "" {
		return configured
	}
	return value
}

func parseCapabilities(value string) (map[string]bool, error) {
	capabilities := map[string]bool{}
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(strings.ToLower(name))
		switch name {
		case "":
		case "data", "files", "updates":
			capabilities[name] = true
		case "all":
			capabilities["data"], capabilities["files"], capabilities["updates"] = true, true, true
		default:
			return nil, fmt.Errorf("unknown capability %q: expected data, files or updates", name)
		}
	}
	return capabilities, nil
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
  -listen      address to listen on (default 127.0.0.1:8787)
  -interval    inventory refresh interval (default 5m)
  -oidc-issuer OpenID Connect issuer, or CONSTELLATION_OIDC_ISSUER
  -oidc-client-id
               OpenID Connect client id, or CONSTELLATION_OIDC_CLIENT_ID
  -oidc-admin-subject
               only subject allowed to sign in, or CONSTELLATION_OIDC_ADMIN_SUBJECT
  -oidc-redirect-url
               exact callback URL, or CONSTELLATION_OIDC_REDIRECT_URL
               the client secret is read only from CONSTELLATION_OIDC_CLIENT_SECRET
  -allow       capabilities beyond the read-only inventory, or CONSTELLATION_ALLOW:
                 data     read rows out of databases
                 files    read the contents of files
                 updates  install package updates
  -file-roots  folders the file browser may open
               (default /var/www,/etc,/var/log,/opt,/srv,/home)
  -audit-log   where changes are recorded (default /var/log/constellation/audit.log)
`)
}
