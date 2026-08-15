// Package browse serves on-demand views of databases and files. Nothing here is
// part of the periodic inventory: it only runs when someone asks for it.
package browse

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/brian0h3c/constellation/internal/sys"
)

// MaxRows caps a page of results so a mistyped limit cannot pull a whole table
// into memory.
const MaxRows = 500

// maxCellLength truncates in SQL rather than in Go, so a row holding a large
// blob never crosses the wire in the first place.
const maxCellLength = 400

// identifier is deliberately stricter than what the engines accept. Table names
// in the wild are word characters; anything else is refused rather than quoted
// and hoped for.
var identifier = regexp.MustCompile(`^[A-Za-z0-9_$][A-Za-z0-9_$-]*$`)

// secretColumn masks values that are credentials by name. It is a courtesy for
// shoulder surfing and screenshots, not an access control.
var secretColumn = regexp.MustCompile(`(?i)pass|secret|token|seed|private|api_?key|salt|hash|otp|mfa|cvv|card_number`)

var (
	ErrBadIdentifier = errors.New("that name is not a valid table or column name")
	ErrNotFound      = errors.New("no such database or table")
	ErrUnsupported   = errors.New("that database engine cannot be browsed")
)

type Table struct {
	Name        string  `json:"name"`
	Rows        int64   `json:"rows"`
	SizeMB      float64 `json:"size_mb"`
	Engine      string  `json:"engine,omitempty"`
	Comment     string  `json:"comment,omitempty"`
	Approximate bool    `json:"approximate"`
}

type Column struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Nullable bool   `json:"nullable"`
	Key      string `json:"key,omitempty"`
	Default  string `json:"default,omitempty"`
	Extra    string `json:"extra,omitempty"`
	Comment  string `json:"comment,omitempty"`
	Masked   bool   `json:"masked"`
}

type Index struct {
	Name    string   `json:"name"`
	Columns []string `json:"columns"`
	Unique  bool     `json:"unique"`
	Type    string   `json:"type,omitempty"`
}

type ForeignKey struct {
	Name             string `json:"name"`
	Column           string `json:"column"`
	ReferencedTable  string `json:"referenced_table"`
	ReferencedColumn string `json:"referenced_column"`
}

type Schema struct {
	Database    string       `json:"database"`
	Table       string       `json:"table"`
	Engine      string       `json:"engine"`
	Columns     []Column     `json:"columns"`
	Indexes     []Index      `json:"indexes"`
	ForeignKeys []ForeignKey `json:"foreign_keys"`
	Rows        int64        `json:"rows"`
	Approximate bool         `json:"approximate"`
}

type Page struct {
	Database    string      `json:"database"`
	Table       string      `json:"table"`
	Columns     []string    `json:"columns"`
	Masked      []bool      `json:"masked"`
	Rows        [][]*string `json:"rows"`
	Total       int64       `json:"total"`
	Approximate bool        `json:"approximate"`
	Limit       int         `json:"limit"`
	Offset      int         `json:"offset"`
}

// Target names a database to browse. Path is set for SQLite, Name for MySQL.
type Target struct {
	Engine string
	Name   string
	Path   string
}

func checkIdentifier(names ...string) error {
	for _, name := range names {
		if !identifier.MatchString(name) {
			return fmt.Errorf("%w: %q", ErrBadIdentifier, name)
		}
	}
	return nil
}

func mysql(ctx context.Context, query string) []string {
	return sys.RunTabular(ctx, "mysql", "-NBe", query)
}

// quoteLiteral escapes a value for use inside a MySQL string literal. It is only
// ever used for identifiers that have already passed checkIdentifier, so this is
// the second of two defences rather than the only one.
func quoteLiteral(value string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(value) + "'"
}

// Tables lists what is inside a database, with sizes so the biggest tables are
// obvious before anything is opened.
func Tables(ctx context.Context, target Target) ([]Table, error) {
	switch target.Engine {
	case "mysql":
		if err := checkIdentifier(target.Name); err != nil {
			return nil, err
		}
		query := fmt.Sprintf(`SELECT table_name, IFNULL(table_rows,0),
			ROUND((data_length+index_length)/1048576,2), IFNULL(engine,''), IFNULL(table_comment,'')
			FROM information_schema.tables
			WHERE table_schema = %s AND table_type = 'BASE TABLE' ORDER BY table_name`,
			quoteLiteral(target.Name))

		tables := []Table{}
		for _, line := range mysql(ctx, query) {
			f := strings.Split(line, "\t")
			if len(f) < 5 {
				continue
			}
			tables = append(tables, Table{
				Name: f[0], Rows: sys.Atoi64(f[1]), SizeMB: sys.Atof(f[2]),
				Engine: f[3], Comment: f[4], Approximate: true,
			})
		}
		return tables, nil

	case "sqlite":
		const query = `SELECT name FROM sqlite_master WHERE type='table'
			AND name NOT LIKE 'sqlite_%' ORDER BY name`
		tables := []Table{}
		for _, name := range sys.Lines(sys.Run(ctx, "sqlite3", "-readonly", target.Path, query)) {
			if !identifier.MatchString(name) {
				continue
			}
			count := sys.Run(ctx, "sqlite3", "-readonly", target.Path,
				fmt.Sprintf(`SELECT COUNT(*) FROM "%s"`, name))
			tables = append(tables, Table{Name: name, Rows: sys.Atoi64(count)})
		}
		return tables, nil
	}
	return nil, ErrUnsupported
}

// Describe returns the shape of a table: columns, indexes and relationships.
func Describe(ctx context.Context, target Target, table string) (*Schema, error) {
	if err := checkIdentifier(table); err != nil {
		return nil, err
	}

	schema := &Schema{Database: target.Name, Table: table, Engine: target.Engine,
		Columns: []Column{}, Indexes: []Index{}, ForeignKeys: []ForeignKey{}}
	if target.Engine == "sqlite" {
		schema.Database = target.Path
	}

	switch target.Engine {
	case "mysql":
		if err := checkIdentifier(target.Name); err != nil {
			return nil, err
		}
		where := fmt.Sprintf("table_schema = %s AND table_name = %s",
			quoteLiteral(target.Name), quoteLiteral(table))

		for _, line := range mysql(ctx, `SELECT column_name, column_type, is_nullable,
			IFNULL(column_key,''), IFNULL(column_default,''), IFNULL(extra,''), IFNULL(column_comment,'')
			FROM information_schema.columns WHERE `+where+` ORDER BY ordinal_position`) {
			f := strings.Split(line, "\t")
			if len(f) < 7 {
				continue
			}
			schema.Columns = append(schema.Columns, Column{
				Name: f[0], Type: f[1], Nullable: f[2] == "YES", Key: f[3],
				Default: f[4], Extra: f[5], Comment: f[6],
				Masked: secretColumn.MatchString(f[0]),
			})
		}
		if len(schema.Columns) == 0 {
			return nil, ErrNotFound
		}

		indexes := map[string]*Index{}
		var order []string
		for _, line := range mysql(ctx, `SELECT index_name, column_name, non_unique, index_type
			FROM information_schema.statistics WHERE `+where+` ORDER BY index_name, seq_in_index`) {
			f := strings.Split(line, "\t")
			if len(f) < 4 {
				continue
			}
			if indexes[f[0]] == nil {
				indexes[f[0]] = &Index{Name: f[0], Unique: f[2] == "0", Type: f[3]}
				order = append(order, f[0])
			}
			indexes[f[0]].Columns = append(indexes[f[0]].Columns, f[1])
		}
		for _, name := range order {
			schema.Indexes = append(schema.Indexes, *indexes[name])
		}

		for _, line := range mysql(ctx, `SELECT constraint_name, column_name,
			referenced_table_name, referenced_column_name FROM information_schema.key_column_usage
			WHERE `+where+` AND referenced_table_name IS NOT NULL ORDER BY constraint_name`) {
			f := strings.Split(line, "\t")
			if len(f) < 4 {
				continue
			}
			schema.ForeignKeys = append(schema.ForeignKeys, ForeignKey{
				Name: f[0], Column: f[1], ReferencedTable: f[2], ReferencedColumn: f[3]})
		}

		schema.Rows, schema.Approximate = mysqlCount(ctx, target.Name, table)

	case "sqlite":
		out := sys.Run(ctx, "sqlite3", "-readonly", "-json", target.Path,
			fmt.Sprintf(`PRAGMA table_info("%s")`, table))
		var info []struct {
			Name       string `json:"name"`
			Type       string `json:"type"`
			NotNull    int    `json:"notnull"`
			Default    any    `json:"dflt_value"`
			PrimaryKey int    `json:"pk"`
		}
		if err := json.Unmarshal([]byte(out), &info); err != nil || len(info) == 0 {
			return nil, ErrNotFound
		}
		for _, c := range info {
			column := Column{Name: c.Name, Type: c.Type, Nullable: c.NotNull == 0,
				Masked: secretColumn.MatchString(c.Name)}
			if c.PrimaryKey > 0 {
				column.Key = "PRI"
			}
			if c.Default != nil {
				column.Default = fmt.Sprint(c.Default)
			}
			schema.Columns = append(schema.Columns, column)
		}
		schema.Rows = sys.Atoi64(sys.Run(ctx, "sqlite3", "-readonly", target.Path,
			fmt.Sprintf(`SELECT COUNT(*) FROM "%s"`, table)))

	default:
		return nil, ErrUnsupported
	}

	return schema, nil
}

// mysqlCount prefers an exact count but falls back to the optimiser's estimate
// on large tables, where COUNT(*) means a full scan.
func mysqlCount(ctx context.Context, database, table string) (int64, bool) {
	estimate := sys.Atoi64(strings.Join(mysql(ctx, fmt.Sprintf(
		`SELECT IFNULL(table_rows,0) FROM information_schema.tables
		 WHERE table_schema = %s AND table_name = %s`,
		quoteLiteral(database), quoteLiteral(table))), ""))

	if estimate > 200000 {
		return estimate, true
	}
	exact := mysql(ctx, fmt.Sprintf("SELECT COUNT(*) FROM `%s`.`%s`", database, table))
	if len(exact) == 0 {
		return estimate, true
	}
	return sys.Atoi64(exact[0]), false
}

// Rows reads a page of a table. There is no free-form SQL anywhere in this path:
// every identifier is validated, the query is assembled here, and the limit is
// clamped.
func Rows(ctx context.Context, target Target, table, sortColumn, direction string, limit, offset int) (*Page, error) {
	schema, err := Describe(ctx, target, table)
	if err != nil {
		return nil, err
	}

	if limit <= 0 || limit > MaxRows {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	if direction != "desc" {
		direction = "asc"
	}
	if sortColumn != "" {
		if err := checkIdentifier(sortColumn); err != nil {
			return nil, err
		}
		if !hasColumn(schema.Columns, sortColumn) {
			return nil, fmt.Errorf("%w: %q", ErrNotFound, sortColumn)
		}
	}

	page := &Page{Database: schema.Database, Table: table, Total: schema.Rows,
		Approximate: schema.Approximate, Limit: limit, Offset: offset, Rows: [][]*string{}}
	for _, column := range schema.Columns {
		page.Columns = append(page.Columns, column.Name)
		page.Masked = append(page.Masked, column.Masked)
	}

	switch target.Engine {
	case "mysql":
		expressions := make([]string, 0, len(schema.Columns))
		for _, column := range schema.Columns {
			expressions = append(expressions, mysqlCellExpression(column))
		}
		query := fmt.Sprintf("SELECT JSON_ARRAY(%s) FROM `%s`.`%s`",
			strings.Join(expressions, ","), target.Name, table)
		if sortColumn != "" {
			query += fmt.Sprintf(" ORDER BY `%s` %s", sortColumn, strings.ToUpper(direction))
		}
		query += fmt.Sprintf(" LIMIT %d OFFSET %d", limit, offset)

		for _, line := range mysql(ctx, query) {
			var cells []*string
			if err := json.Unmarshal([]byte(line), &cells); err != nil {
				continue
			}
			page.Rows = append(page.Rows, cells)
		}

	case "sqlite":
		expressions := make([]string, 0, len(schema.Columns))
		for _, column := range schema.Columns {
			if column.Masked {
				expressions = append(expressions, fmt.Sprintf(
					`CASE WHEN "%s" IS NULL THEN NULL ELSE '••••••' END AS "%s"`, column.Name, column.Name))
				continue
			}
			expressions = append(expressions, fmt.Sprintf(
				`substr(CAST("%s" AS TEXT), 1, %d) AS "%s"`, column.Name, maxCellLength, column.Name))
		}
		query := fmt.Sprintf(`SELECT %s FROM "%s"`, strings.Join(expressions, ","), table)
		if sortColumn != "" {
			query += fmt.Sprintf(` ORDER BY "%s" %s`, sortColumn, strings.ToUpper(direction))
		}
		query += fmt.Sprintf(" LIMIT %d OFFSET %d", limit, offset)

		out := sys.Run(ctx, "sqlite3", "-readonly", "-json", target.Path, query)
		if strings.TrimSpace(out) != "" {
			var records []map[string]*string
			if err := json.Unmarshal([]byte(out), &records); err == nil {
				for _, record := range records {
					cells := make([]*string, 0, len(page.Columns))
					for _, name := range page.Columns {
						cells = append(cells, record[name])
					}
					page.Rows = append(page.Rows, cells)
				}
			}
		}
	}

	return page, nil
}

// mysqlCellExpression renders one column as text. Binary columns become hex so
// the result is always valid JSON, and long values are cut server side.
func mysqlCellExpression(column Column) string {
	name := "`" + column.Name + "`"
	if column.Masked {
		return fmt.Sprintf("IF(%s IS NULL, NULL, '••••••')", name)
	}

	lower := strings.ToLower(column.Type)
	if strings.Contains(lower, "blob") || strings.HasPrefix(lower, "binary") || strings.HasPrefix(lower, "varbinary") {
		return fmt.Sprintf("LEFT(CONCAT('0x', HEX(%s)), %d)", name, maxCellLength)
	}
	return fmt.Sprintf("LEFT(CAST(%s AS CHAR), %d)", name, maxCellLength)
}

func hasColumn(columns []Column, name string) bool {
	for _, column := range columns {
		if column.Name == name {
			return true
		}
	}
	return false
}
