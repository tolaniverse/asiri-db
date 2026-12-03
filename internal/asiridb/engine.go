package asiridb

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"modernc.org/sqlite"
)

const (
	rowCap     = 100
	queryLimit = 5 * time.Second
)

const tablesSQL = `
	SELECT name AS "table" FROM pragma_table_list
	WHERE schema = 'main' AND type IN ('table', 'virtual')
	AND substr(name, 1, 7) <> 'sqlite_' ORDER BY name`

const describeSQL = `
	SELECT name, type, "notnull", dflt_value, pk, hidden
	FROM pragma_table_xinfo(?, 'main') ORDER BY cid`

// BrokerError is a message that is safe to show the person.
type BrokerError struct{ Message string }

func (e *BrokerError) Error() string { return e.Message }

func fail(message string) error { return &BrokerError{Message: message} }

// ReadResult is one capped read. Values are raw SQLite values; the broker
// redacts them before they leave the process.
type ReadResult struct {
	Columns   []string
	Rows      [][]any
	RowCount  int
	Truncated bool
}

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// policy is the strategy passed to SQLite's authorizer. The zero value is a
// read policy; write mode only adds the three mutating actions on main.
type policy struct {
	write     bool
	mutations atomic.Int64
}

func (p *policy) authorize(action sqlite.AuthorizerActionCode, arg1, arg2, databaseName, triggerOrView string) sqlite.AuthorizerReturnCode {
	switch action {
	case sqlite.AuthSelect, sqlite.AuthRead, sqlite.AuthRecursive:
		return sqlite.AuthorizerOK
	case sqlite.AuthFunction:
		if strings.EqualFold(arg2, "load_extension") {
			return sqlite.AuthorizerDeny
		}
		return sqlite.AuthorizerOK
	case sqlite.AuthTransaction, sqlite.AuthSavepoint:
		// The driver's BEGIN/COMMIT are allowed only for an approved write.
		if p.write {
			return sqlite.AuthorizerOK
		}
		return sqlite.AuthorizerDeny
	case sqlite.AuthInsert, sqlite.AuthUpdate, sqlite.AuthDelete:
		if p.write && strings.EqualFold(databaseName, "main") &&
			!strings.HasPrefix(strings.ToLower(arg1), "sqlite_") {
			p.mutations.Add(1)
			return sqlite.AuthorizerOK
		}
		return sqlite.AuthorizerDeny
	}
	return sqlite.AuthorizerDeny
}

type target struct {
	db   *sql.DB
	conn *sql.Conn
}

func (t *target) Close() {
	_ = t.conn.Close()
	_ = t.db.Close()
}

func fileURI(path string) string {
	return (&url.URL{Scheme: "file", Path: filepath.ToSlash(path)}).String()
}

func targetDSN(path string, write bool) string {
	params := "_pragma=trusted_schema(0)&_pragma=foreign_keys(1)&_pragma=busy_timeout(3000)"
	if write {
		params += "&mode=rw&_txlock=immediate"
	} else {
		params += "&mode=ro&_pragma=query_only(1)"
	}
	return fileURI(path) + "?" + params
}

func openTarget(ctx context.Context, path string, write bool) (*target, error) {
	db, err := sql.Open("sqlite", targetDSN(path, write))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &target{db: db, conn: conn}, nil
}

func installPolicy(conn *sql.Conn, p *policy) error {
	return conn.Raw(func(driverConn any) error {
		registerer, ok := driverConn.(sqlite.AuthorizerRegisterer)
		if !ok {
			return errors.New("the sqlite driver does not expose an authorizer")
		}
		return registerer.RegisterAuthorizer(p.authorize)
	})
}

func explain(ctx context.Context, q queryer, statement string) error {
	rows, err := q.QueryContext(ctx, "EXPLAIN "+statement)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
	}
	return rows.Err()
}

func checkStatementShape(operation, statement string) error {
	if operation == "db_tables" || operation == "db_describe" {
		return nil
	}
	word := leadingKeyword(statement)
	if operation == "db_write" {
		switch word {
		case "insert", "update", "delete", "with":
			return nil
		}
		return fail("Expected one INSERT, UPDATE, or DELETE.")
	}
	switch word {
	case "select", "with":
		return nil
	}
	return fail("Expected one SELECT.")
}

// Validate compiles the statement with SQLite under the same policy used for
// execution. It never runs the statement.
func Validate(path, operation string, statement *string) error {
	if operation == "db_tables" || operation == "db_describe" {
		return nil
	}
	if statement == nil {
		return fail("A statement is required.")
	}
	if err := checkStatementShape(operation, *statement); err != nil {
		return err
	}
	stmt, err := singleStatement(*statement)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), queryLimit)
	defer cancel()
	t, err := openTarget(ctx, path, false)
	if err != nil {
		return err
	}
	defer t.Close()
	p := &policy{write: operation == "db_write"}
	if err := installPolicy(t.conn, p); err != nil {
		return err
	}
	if err := explain(ctx, t.conn, stmt); err != nil {
		return err
	}
	if operation == "db_write" && p.mutations.Load() == 0 {
		return fail("A write must be one INSERT, UPDATE, or DELETE.")
	}
	return nil
}

// Read runs one approved read and returns at most rowCap rows.
func Read(path, operation string, statement, table *string) (*ReadResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), queryLimit)
	defer cancel()
	t, err := openTarget(ctx, path, false)
	if err != nil {
		return nil, err
	}
	defer t.Close()

	switch operation {
	case "db_tables":
		rows, err := t.conn.QueryContext(ctx, tablesSQL)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanRows(rows)
	case "db_describe":
		if table == nil {
			return nil, fail("A table name is required.")
		}
		rows, err := t.conn.QueryContext(ctx, describeSQL, *table)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		result, err := scanRows(rows)
		if err != nil {
			return nil, err
		}
		if len(result.Rows) == 0 {
			return nil, fail("Table or view not found.")
		}
		return result, nil
	case "db_query":
		if statement == nil {
			return nil, fail("A statement is required.")
		}
		if err := checkStatementShape(operation, *statement); err != nil {
			return nil, err
		}
		stmt, err := singleStatement(*statement)
		if err != nil {
			return nil, err
		}
		p := &policy{write: false}
		if err := installPolicy(t.conn, p); err != nil {
			return nil, err
		}
		if err := explain(ctx, t.conn, stmt); err != nil {
			return nil, err
		}
		rows, err := t.conn.QueryContext(ctx, stmt)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanRows(rows)
	}
	return nil, fail("Unknown database tool.")
}

// Write runs one approved write inside an immediate transaction and returns
// the number of changed rows.
func Write(path, statement string) (int64, error) {
	if err := checkStatementShape("db_write", statement); err != nil {
		return 0, err
	}
	stmt, err := singleStatement(statement)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), queryLimit)
	defer cancel()
	t, err := openTarget(ctx, path, true)
	if err != nil {
		return 0, err
	}
	defer t.Close()
	tx, err := t.conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	p := &policy{write: true}
	if err := installPolicy(t.conn, p); err != nil {
		return 0, err
	}
	if err := explain(ctx, tx, stmt); err != nil {
		return 0, err
	}
	if p.mutations.Load() == 0 {
		return 0, fail("A write must be one INSERT, UPDATE, or DELETE.")
	}
	if _, err := tx.ExecContext(ctx, stmt); err != nil {
		return 0, err
	}
	var count int64
	if err := tx.QueryRowContext(ctx, "SELECT changes()").Scan(&count); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}

// Verify opens a file as SQLite and reads its schema.
func Verify(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), queryLimit)
	defer cancel()
	t, err := openTarget(ctx, path, false)
	if err != nil {
		return err
	}
	defer t.Close()
	rows, err := t.conn.QueryContext(ctx, "SELECT count(*) FROM sqlite_schema")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
	}
	return rows.Err()
}

func scanRows(rows *sql.Rows) (*ReadResult, error) {
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	result := &ReadResult{Columns: columns, Rows: make([][]any, 0, rowCap)}
	for rows.Next() {
		if len(result.Rows) >= rowCap {
			result.Truncated = true
			break
		}
		raw := make([]any, len(columns))
		dest := make([]any, len(columns))
		for i := range raw {
			dest[i] = &raw[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		result.Rows = append(result.Rows, raw)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	result.RowCount = len(result.Rows)
	return result, nil
}

// --- statement boundary -----------------------------------------------------

func leadingKeyword(s string) string {
	i := 0
	for i < len(s) {
		switch {
		case isSpace(s[i]):
			i++
		case s[i] == '-' && i+1 < len(s) && s[i+1] == '-':
			i += 2
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case s[i] == '/' && i+1 < len(s) && s[i+1] == '*':
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			if i+1 < len(s) {
				i += 2
			} else {
				i = len(s)
			}
		default:
			j := i
			for j < len(s) && isLetter(s[j]) {
				j++
			}
			return strings.ToLower(s[i:j])
		}
	}
	return ""
}

func singleStatement(sqlText string) (string, error) {
	parts := splitStatements(sqlText)
	if len(parts) != 1 {
		return "", fail("One statement per call.")
	}
	return parts[0], nil
}

// splitStatements follows SQLite's lexical rules for comments, quoted
// identifiers, and string literals. The SQLite driver executes every statement
// in a string, so this boundary check is part of the security policy, not just
// input hygiene.
func splitStatements(s string) []string {
	parts := make([]string, 0, 1)
	start := 0
	i := 0
	for i < len(s) {
		switch {
		case s[i] == '-' && i+1 < len(s) && s[i+1] == '-':
			i += 2
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case s[i] == '/' && i+1 < len(s) && s[i+1] == '*':
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			if i+1 < len(s) {
				i += 2
			} else {
				i = len(s)
			}
		case s[i] == '\'' || s[i] == '"' || s[i] == '`':
			quote := s[i]
			i++
			for i < len(s) {
				if s[i] == quote {
					if i+1 < len(s) && s[i+1] == quote {
						i += 2
						continue
					}
					i++
					break
				}
				i++
			}
		case s[i] == '[':
			i++
			for i < len(s) && s[i] != ']' {
				i++
			}
			if i < len(s) {
				i++
			}
		case s[i] == ';':
			if segment := s[start:i]; hasCode(segment) {
				parts = append(parts, segment)
			}
			i++
			start = i
		default:
			i++
		}
	}
	if segment := s[start:]; hasCode(segment) {
		parts = append(parts, segment)
	}
	return parts
}

func hasCode(s string) bool {
	i := 0
	for i < len(s) {
		switch {
		case isSpace(s[i]):
			i++
		case s[i] == '-' && i+1 < len(s) && s[i+1] == '-':
			i += 2
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case s[i] == '/' && i+1 < len(s) && s[i+1] == '*':
			i += 2
			for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
				i++
			}
			if i+1 < len(s) {
				i += 2
			} else {
				i = len(s)
			}
		default:
			return true
		}
	}
	return false
}

func isSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '\f', '\v':
		return true
	}
	return false
}

func isLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
