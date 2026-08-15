package collect

import (
	"context"
	"sort"
	"strings"

	"github.com/brian0h3c/constellation/internal/sys"
)

func mysqlQuery(ctx context.Context, query string) []string {
	if !has(ctx, "mysql") {
		return nil
	}
	return sys.RunTabular(ctx, "mysql", "-NBe", query)
}

func fields(line string, min int) []string {
	parts := strings.Split(line, "\t")
	if len(parts) < min {
		return nil
	}
	return parts
}

func mysqlDatabases(ctx context.Context) map[string]*Database {
	databases := map[string]*Database{}

	const sizes = `SELECT table_schema, COUNT(*), COALESCE(ROUND(SUM(data_length+index_length)/1048576,1),0)
		FROM information_schema.tables
		WHERE table_schema NOT IN ('information_schema','performance_schema','mysql','sys')
		GROUP BY table_schema`
	for _, line := range mysqlQuery(ctx, sizes) {
		f := fields(line, 3)
		if f == nil {
			continue
		}
		databases[f[0]] = &Database{
			Engine: "mysql",
			Name:   f[0],
			Tables: atoi(f[1]),
			SizeMB: atof(f[2]),
		}
	}
	if len(databases) == 0 {
		return databases
	}

	const encoding = `SELECT schema_name, default_character_set_name, default_collation_name
		FROM information_schema.schemata`
	for _, line := range mysqlQuery(ctx, encoding) {
		f := fields(line, 3)
		if f == nil {
			continue
		}
		if db, ok := databases[f[0]]; ok {
			db.Charset, db.Collation = f[1], f[2]
		}
	}

	const tables = `SELECT table_schema, table_name, IFNULL(table_rows,0), ROUND((data_length+index_length)/1048576,1)
		FROM information_schema.tables WHERE table_type = 'BASE TABLE'
		ORDER BY (data_length+index_length) DESC`
	for _, line := range mysqlQuery(ctx, tables) {
		f := fields(line, 4)
		if f == nil {
			continue
		}
		db, ok := databases[f[0]]
		if !ok || len(db.LargestTables) >= 5 {
			continue
		}
		db.LargestTables = append(db.LargestTables, Table{
			Name:   f[1],
			Rows:   atoi64(f[2]),
			SizeMB: atof(f[3]),
		})
	}

	return databases
}

// privilegeLevel summarises a grant so the UI can show intent rather than a
// wall of privilege names.
func privilegeLevel(privileges []string) string {
	if len(privileges) == 0 {
		return "none"
	}
	set := map[string]bool{}
	for _, p := range privileges {
		set[p] = true
	}
	writes := set["INSERT"] || set["UPDATE"] || set["DELETE"]
	structural := set["DROP"] || set["ALTER"] || set["CREATE"]

	switch {
	case writes && structural:
		return "full"
	case writes:
		return "read-write"
	default:
		return "read-only"
	}
}

func mysqlUsers(ctx context.Context) []DBUser {
	schemaGrants := map[string]map[string][]string{}
	const perSchema = `SELECT grantee, table_schema, GROUP_CONCAT(privilege_type ORDER BY privilege_type SEPARATOR ',')
		FROM information_schema.schema_privileges GROUP BY grantee, table_schema`
	for _, line := range mysqlQuery(ctx, perSchema) {
		f := fields(line, 3)
		if f == nil {
			continue
		}
		grantee := strings.ReplaceAll(f[0], "'", "")
		if schemaGrants[grantee] == nil {
			schemaGrants[grantee] = map[string][]string{}
		}
		schemaGrants[grantee][f[1]] = strings.Split(f[2], ",")
	}

	globalGrants := map[string][]string{}
	const global = `SELECT grantee, GROUP_CONCAT(privilege_type ORDER BY privilege_type SEPARATOR ',')
		FROM information_schema.user_privileges GROUP BY grantee`
	for _, line := range mysqlQuery(ctx, global) {
		f := fields(line, 2)
		if f == nil {
			continue
		}
		grantee := strings.ReplaceAll(f[0], "'", "")
		for _, privilege := range strings.Split(f[1], ",") {
			if privilege != "USAGE" {
				globalGrants[grantee] = append(globalGrants[grantee], privilege)
			}
		}
	}

	var users []DBUser
	users = []DBUser{}
	const accounts = `SELECT user, host, plugin, account_locked, password_expired,
		IFNULL(DATE_FORMAT(password_last_changed, '%Y-%m-%d'), '') FROM mysql.user ORDER BY user, host`
	for _, line := range mysqlQuery(ctx, accounts) {
		f := fields(line, 6)
		if f == nil {
			continue
		}
		key := f[0] + "@" + f[1]

		grants := make([]Grant, 0, len(schemaGrants[key]))
		for schema, privileges := range schemaGrants[key] {
			grants = append(grants, Grant{
				Database:   schema,
				Level:      privilegeLevel(privileges),
				Privileges: len(privileges),
			})
		}
		sort.Slice(grants, func(i, j int) bool { return grants[i].Database < grants[j].Database })

		// Emitted as an empty list rather than null so consumers can iterate freely.
		globals := globalGrants[key]
		if globals == nil {
			globals = []string{}
		}

		users = append(users, DBUser{
			User:             f[0],
			Host:             f[1],
			AuthPlugin:       f[2],
			Locked:           f[3] == "Y",
			PasswordExpired:  f[4] == "Y",
			PasswordChanged:  f[5],
			Databases:        grants,
			GlobalPrivileges: globals,
			SystemAccount:    strings.HasPrefix(f[0], "mysql.") || f[0] == "root" || f[0] == "debian-sys-maint",
		})
	}

	return users
}

func sqliteTables(ctx context.Context, path string) []string {
	if !has(ctx, "sqlite3") {
		return nil
	}
	const query = `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`
	return lines(run(ctx, "sqlite3", "-readonly", path, query))
}
