package asiridb

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

var referencePattern = regexp.MustCompile(`^asiri://[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+$`)

var durations = map[string]int64{"once": 0, "15m": 900, "1h": 3600}

var toolOperations = map[string]bool{
	"db_tables": true, "db_describe": true, "db_query": true, "db_write": true,
}

var schemaStatements = []string{
	`CREATE TABLE IF NOT EXISTS databases (
		reference TEXT PRIMARY KEY, path TEXT NOT NULL, supplied_path TEXT NOT NULL, password TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS approvals (
		id TEXT PRIMARY KEY, reference TEXT NOT NULL REFERENCES databases,
		operation TEXT NOT NULL, reason TEXT NOT NULL,
		statement TEXT, table_name TEXT, status TEXT NOT NULL, expires_at REAL,
		result TEXT
	)`,
	`CREATE INDEX IF NOT EXISTS approvals_by_reference
		ON approvals(reference, status, expires_at)`,
	`CREATE TABLE IF NOT EXISTS audit (
		id INTEGER PRIMARY KEY, reference TEXT NOT NULL, operation TEXT NOT NULL,
		fingerprint TEXT NOT NULL, row_count INTEGER, approval_id TEXT NOT NULL,
		outcome TEXT NOT NULL
	)`,
}

// Broker is the facade for registration, approvals, reads, writes, and audit.
// The state database is the single source of truth; the target database is
// opened only after an approval is claimed.
type Broker struct {
	store string
}

func NewBroker(store string) *Broker {
	return &Broker{store: expandHome(store)}
}

func DefaultStore() (string, error) {
	if store := os.Getenv("ASIRI_DB_STORE"); store != "" {
		return expandHome(store), nil
	}
	state := os.Getenv("XDG_STATE_HOME")
	if state == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		state = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(expandHome(state), "asiri-db", "broker.sqlite3"), nil
}

func expandHome(path string) string {
	if path == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return path
	}
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

func absolutePath(path string) (string, error) {
	absolute, err := filepath.Abs(expandHome(path))
	if err != nil {
		return "", err
	}
	return filepath.Clean(absolute), nil
}

func stateDSN(store string) string {
	return fileURI(store) + "?_txlock=immediate&_pragma=foreign_keys(1)&_pragma=busy_timeout(10000)"
}

// ensureStore creates the state file as 0600 and refuses a symlink, a
// non-regular file, another owner, or group/other permissions.
func ensureStore(store string) error {
	if err := os.MkdirAll(filepath.Dir(store), 0o700); err != nil {
		return err
	}
	fd, err := syscall.Open(store, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fail("The broker store must be an owner-only file.")
	}
	file := os.NewFile(uintptr(fd), store)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 ||
		!ok || int(stat.Uid) != os.Getuid() {
		return fail("The broker store must be an owner-only file.")
	}
	return nil
}

func (b *Broker) withTx(ctx context.Context, fn func(*sql.Tx) error) error {
	if err := ensureStore(b.store); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", stateDSN(b.store))
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, statement := range schemaStatements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	if err := migrate(ctx, tx); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func migrate(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, "PRAGMA table_info(databases)")
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var cid, notNull, pk int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &pk); err != nil {
			rows.Close()
			return err
		}
		if name == "supplied_path" {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	if found {
		return nil
	}
	if _, err := tx.ExecContext(ctx, "ALTER TABLE databases ADD COLUMN supplied_path TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE databases SET supplied_path = path WHERE supplied_path = ''")
	return err
}

func checkReference(reference string) error {
	if !referencePattern.MatchString(reference) {
		return fail("Expected a database reference like asiri://dev/sql.")
	}
	return nil
}

func (b *Broker) checkTarget(path string) error {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return fail("Expected an existing SQLite database other than the broker store.")
	}
	storeInfo, err := os.Stat(b.store)
	if err == nil && os.SameFile(info, storeInfo) {
		return fail("Expected an existing SQLite database other than the broker store.")
	}
	return nil
}

func newID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return hex.EncodeToString(raw[:]), nil
}

func nullableString(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func fingerprint(operation string, statement, table *string) string {
	var text []byte
	if statement != nil {
		text = []byte(*statement)
	} else {
		text, _ = json.Marshal([]any{operation, nullableString(table)})
	}
	sum := sha256Sum(text)
	return sum
}

// --- records ---------------------------------------------------------------

type Approval struct {
	ID        string
	Reference string
	Operation string
	Reason    string
	Statement sql.NullString
	Table     sql.NullString
	Status    string
	ExpiresAt sql.NullFloat64
	Result    sql.NullString
}

func lookupApproval(ctx context.Context, tx *sql.Tx, id string) (*Approval, error) {
	row := tx.QueryRowContext(ctx, `
		SELECT id, reference, operation, reason, statement, table_name, status, expires_at, result
		FROM approvals WHERE id = ?`, id)
	var approval Approval
	err := row.Scan(&approval.ID, &approval.Reference, &approval.Operation, &approval.Reason,
		&approval.Statement, &approval.Table, &approval.Status, &approval.ExpiresAt, &approval.Result)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fail("Unknown approval id.")
	}
	if err != nil {
		return nil, err
	}
	return &approval, nil
}

func lookupDatabase(ctx context.Context, tx *sql.Tx, reference string) (string, error) {
	var path string
	err := tx.QueryRowContext(ctx, "SELECT path FROM databases WHERE reference = ?", reference).Scan(&path)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fail("Unknown database reference.")
	}
	return path, err
}

func status(value, id string) map[string]any {
	return map[string]any{"status": value, "approval_id": id}
}

// --- commands --------------------------------------------------------------

func (b *Broker) Add(ctx context.Context, name, path, password string) (map[string]any, error) {
	reference := name
	if !strings.HasPrefix(reference, "asiri://") {
		reference = "asiri://" + reference
	}
	if err := checkReference(reference); err != nil {
		return nil, err
	}
	if password != "" && len([]byte(password)) < 4 {
		return nil, fail("Enter at least four bytes, or leave the SQLite password empty.")
	}
	supplied, err := absolutePath(path)
	if err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(supplied)
	if err != nil {
		return nil, fail("Expected an existing SQLite database other than the broker store.")
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return nil, err
	}
	err = b.withTx(ctx, func(tx *sql.Tx) error {
		if err := b.checkTarget(resolved); err != nil {
			return err
		}
		if err := Verify(resolved); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO databases (reference, path, supplied_path, password)
			VALUES (?, ?, ?, ?)`, reference, resolved, supplied, password)
		if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return fail("That database name is already registered.")
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"status": "added", "reference": reference, "engine": "sqlite"}, nil
}

func (b *Broker) List(ctx context.Context) ([]map[string]any, error) {
	result := make([]map[string]any, 0)
	err := b.withTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT reference FROM databases ORDER BY reference")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var reference string
			if err := rows.Scan(&reference); err != nil {
				return err
			}
			result = append(result, map[string]any{"reference": reference, "engine": "sqlite"})
		}
		return rows.Err()
	})
	return result, err
}

func (b *Broker) Revoke(ctx context.Context, reference string) (map[string]any, error) {
	if err := checkReference(reference); err != nil {
		return nil, err
	}
	err := b.withTx(ctx, func(tx *sql.Tx) error {
		if _, err := lookupDatabase(ctx, tx, reference); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			UPDATE approvals SET status = 'revoked'
			WHERE reference = ? AND status IN ('pending', 'once', 'timed')`, reference)
		return err
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"status": "revoked", "reference": reference}, nil
}

func (b *Broker) Request(ctx context.Context, operation, reference, reason string, statement, table *string) (map[string]any, error) {
	if err := checkReference(reference); err != nil {
		return nil, err
	}
	if !toolOperations[operation] {
		return nil, fail("Unknown database tool.")
	}
	switch operation {
	case "db_tables":
		if statement != nil || table != nil {
			return nil, fail("db_tables takes no statement or table.")
		}
	case "db_describe":
		if table == nil || *table == "" || statement != nil {
			return nil, fail("db_describe needs a table and no statement.")
		}
	case "db_query", "db_write":
		if statement == nil {
			return nil, fail("A statement is required.")
		}
		if table != nil {
			return nil, fail("This tool takes no table.")
		}
	}
	if strings.TrimSpace(reason) == "" {
		return nil, fail("A reason is required.")
	}

	var out map[string]any
	err := b.withTx(ctx, func(tx *sql.Tx) error {
		path, err := lookupDatabase(ctx, tx, reference)
		if err != nil {
			return err
		}
		redactor, err := newRedactor(ctx, tx)
		if err != nil {
			return err
		}
		if statement != nil && redactor.CleanString(*statement) != *statement {
			return fail("Statements cannot contain a stored credential or connection path.")
		}
		cleanReason := redactor.CleanString(reason)

		if operation != "db_write" {
			grant, err := findGrant(ctx, tx, reference, operation, statement, table)
			if err != nil {
				return err
			}
			if grant != nil {
				out, err = b.runRead(ctx, tx, grant, operation, statement, table, path)
				return err
			}
			pending, err := findPending(ctx, tx, reference, operation, cleanReason, statement, table)
			if err != nil {
				return err
			}
			if pending != "" {
				out = status("pending", pending)
				return nil
			}
		}

		if err := b.checkTarget(path); err != nil {
			return err
		}
		if err := Validate(path, operation, statement); err != nil {
			var brokerError *BrokerError
			if errors.As(err, &brokerError) {
				return err
			}
			return fail("SQLite rejected the statement or database.")
		}
		id, err := newID()
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO approvals (id, reference, operation, reason, statement, table_name, status)
			VALUES (?, ?, ?, ?, ?, ?, 'pending')`,
			id, reference, operation, cleanReason, nullableString(statement), nullableString(table))
		if err != nil {
			return err
		}
		out = status("pending", id)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func findGrant(ctx context.Context, tx *sql.Tx, reference, operation string, statement, table *string) (*Approval, error) {
	row := tx.QueryRowContext(ctx, `
		SELECT id, reference, operation, reason, statement, table_name, status, expires_at, result
		FROM approvals
		WHERE reference = ? AND (
			(status = 'once' AND operation = ? AND statement IS ? AND table_name IS ?)
			OR (status = 'timed' AND expires_at > ?)
		)
		ORDER BY (status = 'once') DESC, expires_at DESC LIMIT 1`,
		reference, operation, nullableString(statement), nullableString(table), float64(time.Now().Unix()))
	var approval Approval
	err := row.Scan(&approval.ID, &approval.Reference, &approval.Operation, &approval.Reason,
		&approval.Statement, &approval.Table, &approval.Status, &approval.ExpiresAt, &approval.Result)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &approval, nil
}

func findPending(ctx context.Context, tx *sql.Tx, reference, operation, reason string, statement, table *string) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `
		SELECT id FROM approvals
		WHERE reference = ? AND operation = ? AND reason = ?
		AND statement IS ? AND table_name IS ? AND status = 'pending'
		LIMIT 1`, reference, operation, reason, nullableString(statement), nullableString(table)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func (b *Broker) Approve(ctx context.Context, id, duration string, confirmed *string) (map[string]any, error) {
	if _, ok := durations[duration]; !ok {
		return nil, fail("Invalid approval duration.")
	}
	var out map[string]any
	var path, writeStatement string
	err := b.withTx(ctx, func(tx *sql.Tx) error {
		approval, err := lookupApproval(ctx, tx, id)
		if err != nil {
			return err
		}
		if approval.Status != "pending" {
			out = status(approval.Status, id)
			return nil
		}
		if approval.Operation != "db_write" {
			newStatus := "once"
			var expiry any
			if duration != "once" {
				newStatus = "timed"
				expiry = float64(time.Now().Unix()) + float64(durations[duration])
			}
			if _, err := tx.ExecContext(ctx,
				"UPDATE approvals SET status = ?, expires_at = ? WHERE id = ?", newStatus, expiry, id); err != nil {
				return err
			}
			out = status(newStatus, id)
			return nil
		}
		if duration != "once" {
			return fail("Writes can only be approved once.")
		}
		writeStatement = approval.Statement.String
		redactor, err := newRedactor(ctx, tx)
		if err != nil {
			return err
		}
		if confirmed == nil || *confirmed != writeStatement || redactor.CleanString(writeStatement) != writeStatement {
			return fail("Confirm the exact statement to approve this write.")
		}
		path, err = lookupDatabase(ctx, tx, approval.Reference)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE approvals SET status = 'running' WHERE id = ?", id); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO audit (reference, operation, fingerprint, approval_id, outcome)
			VALUES (?, 'db_write', ?, ?, 'running')`,
			approval.Reference, fingerprint("db_write", &writeStatement, nil), id)
		return err
	})
	if err != nil {
		return nil, err
	}
	if out != nil {
		return out, nil
	}

	// The claim is committed. From here a crash leaves an unknown outcome; the
	// write is never replayed automatically.
	writeErr := b.checkTarget(path)
	var count int64
	if writeErr == nil {
		count, writeErr = Write(path, writeStatement)
	}
	result := status("failed", id)
	if writeErr == nil {
		result = status("completed", id)
		result["row_count"] = count
	} else {
		result["error"] = "SQLite did not complete the write."
	}
	var rowCount any
	if writeErr == nil {
		rowCount = count
	}
	err = b.withTx(ctx, func(tx *sql.Tx) error {
		encoded, err := json.Marshal(result)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			"UPDATE approvals SET status = ?, result = ? WHERE id = ?", result["status"], string(encoded), id); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			"UPDATE audit SET row_count = ?, outcome = ? WHERE approval_id = ?", rowCount, result["status"], id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (b *Broker) Deny(ctx context.Context, id string) (map[string]any, error) {
	var out map[string]any
	err := b.withTx(ctx, func(tx *sql.Tx) error {
		approval, err := lookupApproval(ctx, tx, id)
		if err != nil {
			return err
		}
		if approval.Status == "pending" {
			if _, err := tx.ExecContext(ctx, "UPDATE approvals SET status = 'denied' WHERE id = ?", id); err != nil {
				return err
			}
			out = status("denied", id)
			return nil
		}
		out = status(approval.Status, id)
		return nil
	})
	return out, err
}

func (b *Broker) Pending(ctx context.Context, id string) (any, error) {
	var out any
	err := b.withTx(ctx, func(tx *sql.Tx) error {
		if id != "" {
			approval, err := lookupApproval(ctx, tx, id)
			if err != nil {
				return err
			}
			if approval.Status != "pending" {
				out = status(approval.Status, id)
				return nil
			}
			details, err := describeApproval(ctx, tx, approval)
			if err != nil {
				return err
			}
			out = details
			return nil
		}
		rows, err := tx.QueryContext(ctx, "SELECT id, reference, operation, reason, statement, table_name, status, expires_at, result FROM approvals WHERE status = 'pending' ORDER BY rowid")
		if err != nil {
			return err
		}
		approvals := make([]*Approval, 0)
		for rows.Next() {
			var approval Approval
			if err := rows.Scan(&approval.ID, &approval.Reference, &approval.Operation, &approval.Reason,
				&approval.Statement, &approval.Table, &approval.Status, &approval.ExpiresAt, &approval.Result); err != nil {
				rows.Close()
				return err
			}
			approvals = append(approvals, &approval)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		list := make([]map[string]any, 0, len(approvals))
		for _, approval := range approvals {
			details, err := describeApproval(ctx, tx, approval)
			if err != nil {
				return err
			}
			list = append(list, details)
		}
		out = list
		return nil
	})
	return out, err
}

func describeApproval(ctx context.Context, tx *sql.Tx, approval *Approval) (map[string]any, error) {
	redactor, err := newRedactor(ctx, tx)
	if err != nil {
		return nil, err
	}
	details := status("pending", approval.ID)
	details["reference"] = approval.Reference
	details["operation"] = approval.Operation
	details["reason"] = redactor.CleanString(approval.Reason)
	details["statement"] = nil
	if approval.Statement.Valid {
		details["statement"] = redactor.CleanString(approval.Statement.String)
	}
	details["table"] = nil
	if approval.Table.Valid {
		details["table"] = redactor.CleanString(approval.Table.String)
	}
	return details, nil
}

func (b *Broker) Result(ctx context.Context, operation, id string) (map[string]any, error) {
	var out map[string]any
	err := b.withTx(ctx, func(tx *sql.Tx) error {
		approval, err := lookupApproval(ctx, tx, id)
		if err != nil {
			return err
		}
		if approval.Operation != operation {
			return fail("Approval belongs to a different tool.")
		}
		switch approval.Status {
		case "completed", "failed":
			out, err = decodeResult(approval.Result.String)
			return err
		case "once", "timed":
			path, err := lookupDatabase(ctx, tx, approval.Reference)
			if err != nil {
				return err
			}
			var statement, table *string
			if approval.Statement.Valid {
				statement = &approval.Statement.String
			}
			if approval.Table.Valid {
				table = &approval.Table.String
			}
			out, err = b.runRead(ctx, tx, approval, operation, statement, table, path)
			return err
		default:
			out = status(approval.Status, id)
			return nil
		}
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func decodeResult(encoded string) (map[string]any, error) {
	result := map[string]any{}
	if err := json.Unmarshal([]byte(encoded), &result); err != nil {
		return nil, err
	}
	if value, ok := result["row_count"].(float64); ok && value == float64(int64(value)) {
		result["row_count"] = int64(value)
	}
	return result, nil
}

func (b *Broker) runRead(ctx context.Context, tx *sql.Tx, approval *Approval, operation string, statement, table *string, path string) (map[string]any, error) {
	now := float64(time.Now().Unix())
	if approval.Status == "timed" && (!approval.ExpiresAt.Valid || approval.ExpiresAt.Float64 <= now) {
		if _, err := tx.ExecContext(ctx, "UPDATE approvals SET status = 'expired' WHERE id = ?", approval.ID); err != nil {
			return nil, err
		}
		return status("expired", approval.ID), nil
	}
	if approval.Status == "once" {
		if _, err := tx.ExecContext(ctx, "UPDATE approvals SET status = 'spent' WHERE id = ?", approval.ID); err != nil {
			return nil, err
		}
	}

	result := status("completed", approval.ID)
	redactor, err := newRedactor(ctx, tx)
	if err != nil {
		return nil, err
	}
	runErr := func() error {
		if err := b.checkTarget(path); err != nil {
			return err
		}
		if statement != nil {
			if err := checkStatementShape(operation, *statement); err != nil {
				return err
			}
			if redactor.CleanString(*statement) != *statement {
				return fail("Statements cannot contain a stored credential or connection path.")
			}
		}
		data, err := Read(path, operation, statement, table)
		if err != nil {
			return err
		}
		columns := make([]any, len(data.Columns))
		for i, column := range data.Columns {
			columns[i] = redactor.CleanString(column)
		}
		rows := make([]any, len(data.Rows))
		for i, row := range data.Rows {
			cleaned := make([]any, len(row))
			for j, value := range row {
				cleaned[j] = redactor.CleanValue(value)
			}
			rows[i] = cleaned
		}
		result["columns"] = columns
		result["rows"] = rows
		result["row_count"] = data.RowCount
		result["truncated"] = data.Truncated
		return nil
	}()
	if runErr != nil {
		result = status("failed", approval.ID)
		result["error"] = "SQLite did not complete the read."
	}
	var rowCount any
	if value, ok := result["row_count"]; ok {
		rowCount = value
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO audit (reference, operation, fingerprint, row_count, approval_id, outcome)
		VALUES (?, ?, ?, ?, ?, ?)`,
		approval.Reference, operation, fingerprint(operation, statement, table),
		rowCount, approval.ID, result["status"])
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (b *Broker) Audit(ctx context.Context) ([]map[string]any, error) {
	result := make([]map[string]any, 0)
	err := b.withTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT reference, operation, fingerprint, row_count, approval_id, outcome
			FROM audit ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var reference, operation, fingerprintValue, approvalID, outcome string
			var rowCount sql.NullInt64
			if err := rows.Scan(&reference, &operation, &fingerprintValue, &rowCount, &approvalID, &outcome); err != nil {
				return err
			}
			entry := map[string]any{
				"reference": reference, "operation": operation, "fingerprint": fingerprintValue,
				"approval_id": approvalID, "outcome": outcome, "row_count": nil,
			}
			if rowCount.Valid {
				entry["row_count"] = rowCount.Int64
			}
			result = append(result, entry)
		}
		return rows.Err()
	})
	return result, err
}

func sha256Sum(value []byte) string {
	sum := sha256.Sum256(value)
	return fmt.Sprintf("%x", sum[:])
}
