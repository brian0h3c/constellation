// Command constellation reports what is deployed on a server: sites, runtimes,
// databases and the services behind them.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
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
	username := flags.String("username", "", "basic auth username (empty disables auth)")
	password := flags.String("password", "", "basic auth password")
	requireAuth := flags.Bool("require-auth", false, "refuse to start without authentication")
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
	oidcOptions := server.OIDCOptions{
		Issuer:       envOrValue("CONSTELLATION_OIDC_ISSUER", *oidcIssuer),
		ClientID:     envOrValue("CONSTELLATION_OIDC_CLIENT_ID", *oidcClientID),
		ClientSecret: os.Getenv("CONSTELLATION_OIDC_CLIENT_SECRET"),
		AdminSubject: envOrValue("CONSTELLATION_OIDC_ADMIN_SUBJECT", *oidcAdminSubject),
		RedirectURL:  envOrValue("CONSTELLATION_OIDC_REDIRECT_URL", *oidcRedirectURL),
	}
	oidcConfigured := oidcOptions.Issuer != "" || oidcOptions.ClientID != "" ||
		oidcOptions.ClientSecret != "" || oidcOptions.AdminSubject != "" || oidcOptions.RedirectURL != ""
	if oidcConfigured && user != "" {
		return fmt.Errorf("configure either OpenID Connect or basic auth, not both")
	}

	enabled := *allow
	if value := os.Getenv("CONSTELLATION_ALLOW"); value != "" {
		enabled = value
	}
	capabilities, err := parseCapabilities(enabled)
	if err != nil {
		return err
	}

	// Capabilities beyond the read-only inventory need something in front of them.
	// A loopback listener is already behind whatever proxy published it, so the
	// check is about reachability rather than about this process holding the
	// password itself.
	if len(capabilities) > 0 && user == "" && !oidcConfigured && !loopbackOnly(*listen) {
		return fmt.Errorf("refusing to enable %s on %s without authentication",
			strings.Join(sortedKeys(capabilities), ", "), *listen)
	}

	options := server.Options{
		Listen:       *listen,
		Interval:     *interval,
		Username:     user,
		Password:     pass,
		OIDC:         oidcOptions,
		RequireAuth:  *requireAuth,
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

func sortedKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func loopbackOnly(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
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
  -username    basic auth username, or CONSTELLATION_USERNAME
  -password    basic auth password, or CONSTELLATION_PASSWORD
	-require-auth
							 refuse to start unless OpenID Connect or basic auth is configured
	-oidc-issuer OpenID Connect issuer, or CONSTELLATION_OIDC_ISSUER
	-oidc-client-id
							 OpenID Connect client id, or CONSTELLATION_OIDC_CLIENT_ID
	-oidc-admin-subject
							 only subject allowed to sign in, or CONSTELLATION_OIDC_ADMIN_SUBJECT
	-oidc-redirect-url
							 exact callback URL, or CONSTELLATION_OIDC_REDIRECT_URL
							 client secret is accepted only through CONSTELLATION_OIDC_CLIENT_SECRET
  -allow       capabilities beyond the read-only inventory, or CONSTELLATION_ALLOW:
                 data     read rows out of databases
                 files    read the contents of files
                 updates  install package updates
  -file-roots  folders the file browser may open
               (default /var/www,/etc,/var/log,/opt,/srv,/home)
  -audit-log   where changes are recorded (default /var/log/constellation/audit.log)
`)
}
