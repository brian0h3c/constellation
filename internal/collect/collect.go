package collect

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Run inspects the server and returns everything it can determine. It never
// fails as a whole: anything undiscoverable is simply left out.
func Run(ctx context.Context) Report {
	pools := phpPools()
	databases := mysqlDatabases(ctx)

	report := Report{
		GeneratedAt: time.Now().UTC(),
		Host:        hostInfo(ctx),
		Resources:   resourceInfo(ctx),
		Projects:    []Project{},
	}

	for _, block := range nginxServers(ctx) {
		if project, ok := buildProject(ctx, block, pools, databases); ok {
			report.Projects = append(report.Projects, project)
		}
	}
	sort.Slice(report.Projects, func(i, j int) bool {
		return report.Projects[i].PrimaryDomain < report.Projects[j].PrimaryDomain
	})

	// SQLite files ship with their application rather than a server, so they only
	// become visible once the projects have been walked.
	for _, project := range report.Projects {
		db := project.Database
		if db != nil && db.Engine == "sqlite" && databases[db.Name] == nil {
			databases[db.Name] = db
		}
	}

	report.Databases = make([]Database, 0, len(databases))
	for _, db := range databases {
		report.Databases = append(report.Databases, *db)
	}
	sort.Slice(report.Databases, func(i, j int) bool {
		if report.Databases[i].Engine != report.Databases[j].Engine {
			return report.Databases[i].Engine < report.Databases[j].Engine
		}
		return report.Databases[i].Name < report.Databases[j].Name
	})

	report.DatabaseUsers = mysqlUsers(ctx)
	report.UnusedPools = unusedPools(pools, report.Projects)
	report.Runtimes = runtimeVersions(ctx, pools)
	report.Users = systemUsers(ctx)
	report.SSH = sshPolicy(ctx)
	report.Updates = updateStatus(ctx)

	return report
}

func buildProject(ctx context.Context, block serverBlock, pools map[string]pool, databases map[string]*Database) (Project, bool) {
	serverName := directive(block.lines, "server_name")
	if serverName == "" || serverName == "_" || serverName == "localhost" {
		return Project{}, false
	}

	documentRoot := directive(block.lines, "root")
	fastcgi := directiveAll(block.lines, "fastcgi_pass")
	proxies := directiveAll(block.lines, "proxy_pass")

	// A block that only redirects describes no project of its own.
	if directive(block.lines, "return") != "" && documentRoot == "" && len(fastcgi) == 0 && len(proxies) == 0 {
		return Project{}, false
	}

	domains := strings.Fields(serverName)
	project := Project{
		PrimaryDomain: domains[0],
		Domains:       domains,
		URL:           "https://" + domains[0],
		DocumentRoot:  documentRoot,
		NginxConfig:   block.file,
		Type:          "static",
		Runtime:       Runtime{Kind: "static"},
	}

	switch {
	case len(fastcgi) > 0:
		project.Type = "php"
		socket := strings.TrimPrefix(fastcgi[0], "unix:")
		project.Runtime = Runtime{Kind: "php-fpm", Socket: socket}
		if p, ok := pools[socket]; ok {
			project.Runtime.Version = p.Version
			project.Runtime.Pool = p.Name
			project.Runtime.User = p.User
			project.Runtime.ProcessManager = p.ProcessManager
			project.Runtime.MaxChildren = p.MaxChildren
			project.Runtime.Service = p.Service
			project.Runtime.Status = poolStats(ctx, p)
		}
	case len(proxies) > 0:
		project.Type = "proxy"
		port := 0
		if parsed, err := url.Parse(proxies[0]); err == nil {
			port = atoi(parsed.Port())
		}
		unit, process := unitForPort(ctx, port)
		project.Runtime = Runtime{
			Kind:     "proxy",
			Upstream: proxies[0],
			Port:     port,
			Process:  process,
			Service:  unit,
		}
	}

	// Framework layouts serve from public/, but the application is its parent.
	appDir := documentRoot
	if appDir != "" && filepath.Base(appDir) == "public" {
		appDir = filepath.Dir(appDir)
	}
	if appDir == "" {
		appDir = workingDirectory(ctx, project.Runtime.Service)
	}

	project.Path = appDir
	project.Name = project.PrimaryDomain
	if appDir != "" {
		project.Name = filepath.Base(appDir)
		project.Owner = ownerOf(appDir)
		project.SizeBytes = directorySize(ctx, appDir)
		project.Git = gitInfo(ctx, appDir)
		project.Database = databaseFor(ctx, appDir, databases)
	}

	project.Service = serviceInfo(ctx, project.Runtime.Service)
	project.TLS = certificateInfo(directive(block.lines, "ssl_certificate"))

	return project, true
}

// databaseFor reads an application's own configuration to learn which database
// it uses. Credentials are filtered out before this point.
func databaseFor(ctx context.Context, appDir string, databases map[string]*Database) *Database {
	env := envConfig(filepath.Join(appDir, ".env"))
	if env == nil {
		return nil
	}

	if name := env["DB_DATABASE"]; name != "" {
		database := Database{
			Engine: "mysql",
			Name:   name,
			User:   env["DB_USERNAME"],
			Host:   env["DB_HOST"],
			Port:   env["DB_PORT"],
		}
		if engine := env["DB_DRIVER"]; engine != "" {
			database.Engine = engine
		}
		if known, ok := databases[name]; ok {
			database.Tables = known.Tables
			database.SizeMB = known.SizeMB
			database.Charset = known.Charset
			database.Collation = known.Collation
			database.LargestTables = known.LargestTables
		}
		return &database
	}

	path := env["DATABASE_PATH"]
	if path == "" {
		return nil
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(appDir, strings.TrimPrefix(path, "./"))
	}
	database := Database{
		Engine:     "sqlite",
		Name:       filepath.Base(path),
		Path:       path,
		TableNames: sqliteTables(ctx, path),
	}
	database.Tables = len(database.TableNames)
	if info, err := os.Stat(path); err == nil {
		database.SizeMB = float64(int(float64(info.Size())/1048576*10)) / 10
		database.ModifiedAt = info.ModTime().UTC().Format(time.RFC3339)
	}
	return &database
}

func unusedPools(pools map[string]pool, projects []Project) []PoolRef {
	used := map[string]bool{}
	for _, project := range projects {
		if project.Runtime.Socket != "" {
			used[project.Runtime.Socket] = true
		}
	}

	unused := []PoolRef{}
	for socket, p := range pools {
		if !used[socket] {
			unused = append(unused, PoolRef{Pool: p.Name, Version: p.Version, Service: p.Service})
		}
	}
	sort.Slice(unused, func(i, j int) bool { return unused[i].Pool < unused[j].Pool })
	return unused
}

func runtimeVersions(ctx context.Context, pools map[string]pool) Runtimes {
	seen := map[string]bool{}
	versions := []string{}
	for _, p := range pools {
		if p.Version != "" && !seen[p.Version] {
			seen[p.Version] = true
			versions = append(versions, p.Version)
		}
	}
	sort.Strings(versions)

	return Runtimes{
		// nginx reports its version on stderr.
		Nginx: strings.TrimPrefix(shell(ctx, "nginx -v 2>&1"), "nginx version: "),
		MySQL: strings.TrimSpace(strings.Join(mysqlQuery(ctx, "SELECT VERSION()"), "")),
		Node:  run(ctx, "node", "--version"),
		PHP:   versions,
	}
}
