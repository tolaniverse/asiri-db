package asiridb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const (
	testReference = "asiri://dev/sql"
	testSecret    = "local-test-password"
)

type testEnv struct {
	path  string
	store string
}

func setup(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	env := &testEnv{
		path:  filepath.Join(dir, "invoices.sqlite3"),
		store: filepath.Join(dir, "broker.sqlite3"),
	}
	t.Setenv("ASIRI_DB_STORE", env.store)

	db, err := sql.Open("sqlite", fileURI(env.path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE invoices (id INTEGER PRIMARY KEY, status TEXT)`); err != nil {
		t.Fatal(err)
	}
	statement, err := db.Prepare(`INSERT INTO invoices VALUES (?, 'open')`)
	if err != nil {
		t.Fatal(err)
	}
	defer statement.Close()
	for id := 1; id <= 102; id++ {
		if _, err := statement.Exec(id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewBroker(env.store).Add(context.Background(), "dev/sql", env.path, testSecret); err != nil {
		t.Fatal(err)
	}
	return env
}

func invoke(t *testing.T, env *testEnv, args ...string) (string, string, int) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr)
	output := stdout.String() + stderr.String()
	private := []string{testSecret}
	if env.path != "" {
		private = append(private, env.path, fileURI(env.path))
	}
	for _, value := range private {
		if value == "" {
			continue
		}
		if strings.Contains(output, value) {
			t.Fatalf("private value %q leaked in output:\n%s", value, output)
		}
	}
	return stdout.String(), stderr.String(), code
}

func call(t *testing.T, env *testEnv, args ...string) any {
	t.Helper()
	stdout, stderr, code := invoke(t, env, args...)
	if code != 0 {
		t.Fatalf("command %v exited %d\nstdout: %s\nstderr: %s", args, code, stdout, stderr)
	}
	var value any
	if err := json.Unmarshal([]byte(stdout), &value); err != nil {
		t.Fatalf("command %v returned invalid JSON: %v\n%s", args, err, stdout)
	}
	return value
}

func callCode(t *testing.T, env *testEnv, code int, args ...string) any {
	t.Helper()
	stdout, stderr, got := invoke(t, env, args...)
	if got != code {
		t.Fatalf("command %v exited %d, want %d\nstdout: %s\nstderr: %s", args, got, code, stdout, stderr)
	}
	if code == 1 && strings.HasPrefix(args[0], "run") {
		return nil
	}
	var value any
	if err := json.Unmarshal([]byte(stdout), &value); err != nil {
		t.Fatalf("command %v returned invalid JSON: %v\n%s", args, err, stdout)
	}
	return value
}

func tool(t *testing.T, env *testEnv, operation string, args ...string) any {
	t.Helper()
	base := []string{"tool", operation, testReference, "--reason", "test"}
	return call(t, env, append(base, args...)...)
}

func toolCode(t *testing.T, env *testEnv, code int, operation string, args ...string) any {
	t.Helper()
	base := []string{"tool", operation, testReference, "--reason", "test"}
	return callCode(t, env, code, append(base, args...)...)
}

func poll(t *testing.T, env *testEnv, operation, approval string) any {
	t.Helper()
	return call(t, env, "tool", operation, "--approval-id", approval)
}

func pollCode(t *testing.T, env *testEnv, code int, operation, approval string) any {
	t.Helper()
	return callCode(t, env, code, "tool", operation, "--approval-id", approval)
}

func asMap(t *testing.T, value any) map[string]any {
	t.Helper()
	result, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("expected object, got %T (%v)", value, value)
	}
	return result
}

func asSlice(t *testing.T, value any) []any {
	t.Helper()
	result, ok := value.([]any)
	if !ok {
		t.Fatalf("expected array, got %T (%v)", value, value)
	}
	return result
}

func approveID(t *testing.T, value any) string {
	t.Helper()
	approval := asMap(t, value)
	id, ok := approval["approval_id"].(string)
	if !ok || id == "" {
		t.Fatalf("missing approval id in %v", approval)
	}
	return id
}

func invoiceStatus(t *testing.T, env *testEnv, id int) any {
	t.Helper()
	db, err := sql.Open("sqlite", fileURI(env.path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var status any
	err = db.QueryRow("SELECT status FROM invoices WHERE id = ?", id).Scan(&status)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return status
}

func updateTarget(t *testing.T, env *testEnv, statement string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", fileURI(env.path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(statement, args...); err != nil {
		t.Fatal(err)
	}
}

func updateStore(t *testing.T, env *testEnv, statement string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", fileURI(env.store))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(statement, args...); err != nil {
		t.Fatal(err)
	}
}

func TestRegisterAndList(t *testing.T) {
	env := setup(t)
	added := asMap(t, call(t, env, "add", "qa/invoices", "--path", env.path, "--no-password"))
	if added["status"] != "added" || added["reference"] != "asiri://qa/invoices" {
		t.Fatalf("unexpected add result: %v", added)
	}
	list := asSlice(t, call(t, env, "ls"))
	if len(list) != 2 {
		t.Fatalf("expected two databases, got %v", list)
	}
	first := asMap(t, list[0])
	second := asMap(t, list[1])
	if first["reference"] != testReference || first["engine"] != "sqlite" {
		t.Fatalf("unexpected first entry: %v", first)
	}
	if second["reference"] != "asiri://qa/invoices" || second["engine"] != "sqlite" {
		t.Fatalf("unexpected second entry: %v", second)
	}
	info, err := os.Stat(env.store)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("store mode is %o, want 600", info.Mode().Perm())
	}
}

func TestOnceReadIsSpentAndHumanUsesTheSameBroker(t *testing.T) {
	env := setup(t)
	pending := tool(t, env, "db_tables")
	grant := approveID(t, pending)
	if !reflect.DeepEqual(poll(t, env, "db_tables", grant), pending) {
		t.Fatalf("poll before approval changed the pending response")
	}
	asMap(t, call(t, env, "approve", grant))

	stdout, stderr, code := invoke(t, env, "run", "db", "--reason", "human listing", testReference)
	if code != 0 {
		t.Fatalf("human run exited %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, `"invoices"`) {
		t.Fatalf("human output did not list invoices: %s", stdout)
	}
	if asMap(t, poll(t, env, "db_tables", grant))["status"] != "spent" {
		t.Fatalf("once grant was not spent")
	}
	next := approveID(t, tool(t, env, "db_tables"))
	if next == grant {
		t.Fatalf("a spent grant was reused")
	}
}

func TestReadWindowDescriptionCapExpirationAndRevoke(t *testing.T) {
	env := setup(t)
	statement := "SELECT id, status FROM invoices ORDER BY id"
	grant := approveID(t, tool(t, env, "db_query", "--statement", statement))
	asMap(t, call(t, env, "approve", grant, "--duration", "15m"))
	result := asMap(t, poll(t, env, "db_query", grant))
	if rows := asSlice(t, result["rows"]); len(rows) != 100 {
		t.Fatalf("expected 100 rows, got %d", len(rows))
	}
	if result["truncated"] != true || result["row_count"] != float64(100) {
		t.Fatalf("unexpected cap result: %v", result)
	}
	if got := approveID(t, tool(t, env, "db_describe", "--table", "invoices")); got != grant {
		t.Fatalf("timed grant did not cover describe: %s != %s", got, grant)
	}

	updateStore(t, env, "UPDATE approvals SET expires_at = 0 WHERE id = ?", grant)
	if asMap(t, poll(t, env, "db_query", grant))["status"] != "expired" {
		t.Fatalf("expired grant was not marked expired")
	}

	second := approveID(t, tool(t, env, "db_tables"))
	asMap(t, call(t, env, "approve", second, "--duration", "1h"))
	asMap(t, call(t, env, "revoke", testReference))
	if asMap(t, poll(t, env, "db_tables", second))["status"] != "revoked" {
		t.Fatalf("live grant was not revoked")
	}
	if asMap(t, tool(t, env, "db_tables"))["status"] != "pending" {
		t.Fatalf("a new read did not create a new approval")
	}
}

func TestWriteRequiresItsOwnExactOneTimeApproval(t *testing.T) {
	env := setup(t)
	read := approveID(t, tool(t, env, "db_tables"))
	asMap(t, call(t, env, "approve", read, "--duration", "1h"))

	statement := "UPDATE invoices SET status = status || '-paid' WHERE id = 42"
	pending := tool(t, env, "db_write", "--statement", statement)
	approval := approveID(t, pending)
	if asMap(t, call(t, env, "pending", approval))["statement"] != statement {
		t.Fatalf("pending did not show the exact statement")
	}
	if invoiceStatus(t, env, 42) != "open" {
		t.Fatalf("invoice changed before approval")
	}
	if other := approveID(t, tool(t, env, "db_write", "--statement", statement)); other == approval {
		t.Fatalf("a second write reused the first approval")
	}
	if _, _, code := invoke(t, env, "approve", approval, "--statement", statement+" "); code != 1 {
		t.Fatalf("approve accepted a different statement")
	}
	if _, _, code := invoke(t, env, "approve", approval, "--duration", "1h", "--statement", statement); code != 1 {
		t.Fatalf("approve accepted a timed write")
	}
	if invoiceStatus(t, env, 42) != "open" {
		t.Fatalf("invoice changed after rejected approvals")
	}

	var wait sync.WaitGroup
	codes := make([]int, 2)
	for i := 0; i < 2; i++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			var stdout, stderr bytes.Buffer
			codes[index] = Run([]string{"approve", approval, "--statement", statement}, &stdout, &stderr)
		}(i)
	}
	wait.Wait()
	for i, code := range codes {
		if code != 0 {
			t.Fatalf("concurrent approve %d exited %d", i, code)
		}
	}
	if invoiceStatus(t, env, 42) != "open-paid" {
		t.Fatalf("write did not run exactly once")
	}
	if asMap(t, poll(t, env, "db_write", approval))["row_count"] != float64(1) {
		t.Fatalf("write result did not record one row")
	}

	sum := sha256.Sum256([]byte(statement))
	audit := asSlice(t, call(t, env, "audit"))
	if len(audit) != 1 {
		t.Fatalf("expected one audit record, got %v", audit)
	}
	entry := asMap(t, audit[0])
	if entry["reference"] != testReference || entry["operation"] != "db_write" ||
		entry["fingerprint"] != hex.EncodeToString(sum[:]) ||
		entry["row_count"] != float64(1) || entry["approval_id"] != approval ||
		entry["outcome"] != "completed" {
		t.Fatalf("unexpected audit record: %v", entry)
	}
}

func TestHumanWriteWaitsForApproval(t *testing.T) {
	env := setup(t)
	statement := "WITH invoice AS (SELECT 42 AS id) DELETE FROM invoices WHERE id IN (SELECT id FROM invoice)"
	stdout, stderr, code := invoke(t, env, "run", "db", "--write", "--reason", "remove invoice", testReference, "--", statement)
	if code != 0 {
		t.Fatalf("human write exited %d: %s", code, stderr)
	}
	if stdout != "" {
		t.Fatalf("pending write wrote to stdout: %q", stdout)
	}
	fields := strings.Fields(strings.TrimSpace(stderr))
	if len(fields) == 0 {
		t.Fatalf("missing pending approval on stderr")
	}
	approval := fields[len(fields)-1]
	if invoiceStatus(t, env, 42) != "open" {
		t.Fatalf("write ran before approval")
	}
	asMap(t, call(t, env, "approve", approval, "--statement", statement))
	if invoiceStatus(t, env, 42) != nil {
		t.Fatalf("approved delete did not run")
	}
}

func TestParserAndReadPolicyApplyWithOrWithoutAGrant(t *testing.T) {
	env := setup(t)
	statements := []string{
		"SELECT 1; SELECT 2",
		"WITH target AS (SELECT 42) UPDATE invoices SET status='paid'",
		"PRAGMA database_list",
		"ATTACH DATABASE ':memory:' AS other",
		"SELECT load_extension('extension')",
	}
	for _, statement := range statements {
		if asMap(t, toolCode(t, env, 1, "db_query", "--statement", statement))["status"] != "error" {
			t.Fatalf("statement was not rejected before approval: %s", statement)
		}
	}
	read := approveID(t, tool(t, env, "db_tables"))
	asMap(t, call(t, env, "approve", read, "--duration", "1h"))
	for _, statement := range statements {
		if asMap(t, toolCode(t, env, 1, "db_query", "--statement", statement))["status"] != "failed" {
			t.Fatalf("statement was not denied under a grant: %s", statement)
		}
	}
	quoted := asMap(t, tool(t, env, "db_query", "--statement", "/* read */ SELECT ';' AS value; -- comment"))
	if !reflect.DeepEqual(quoted["rows"], []any{[]any{";"}}) {
		t.Fatalf("quoted semicolon was misread: %v", quoted["rows"])
	}
	for _, statement := range []string{
		"DROP TABLE invoices",
		"WITH c AS (SELECT 1) SELECT * FROM c",
		"DELETE FROM invoices; SELECT 1",
	} {
		if asMap(t, toolCode(t, env, 1, "db_write", "--statement", statement))["status"] != "error" {
			t.Fatalf("write statement was not rejected: %s", statement)
		}
	}
	if invoiceStatus(t, env, 42) != "open" {
		t.Fatalf("a rejected write changed the database")
	}
}

func TestDenialAndResultRedaction(t *testing.T) {
	env := setup(t)
	statement := "DELETE FROM invoices WHERE id = 42"
	approval := approveID(t, tool(t, env, "db_write", "--statement", statement))
	asMap(t, call(t, env, "deny", approval))
	if asMap(t, call(t, env, "approve", approval, "--statement", statement))["status"] != "denied" {
		t.Fatalf("denied write could still be approved")
	}
	if asMap(t, poll(t, env, "db_write", approval))["status"] != "denied" {
		t.Fatalf("denied write did not stay denied")
	}
	if invoiceStatus(t, env, 42) != "open" {
		t.Fatalf("denied write changed the database")
	}

	updateTarget(t, env, "UPDATE invoices SET status = ? WHERE id = 1", testSecret+" "+fileURI(env.path)+"?mode=rw")
	read := approveID(t, tool(t, env, "db_query", "--statement", "SELECT status FROM invoices WHERE id = 1"))
	asMap(t, call(t, env, "approve", read))
	if !reflect.DeepEqual(asMap(t, poll(t, env, "db_query", read))["rows"], []any{[]any{"[REDACTED] [REDACTED]"}}) {
		t.Fatalf("result was not redacted")
	}
	tables := approveID(t, tool(t, env, "db_tables"))
	asMap(t, call(t, env, "approve", tables, "--duration", "15m"))
	stdout, stderr, code := invoke(t, env, "run", "db", "--reason", "read", testReference, "--", "SELECT status FROM invoices WHERE id = 1")
	if code != 0 {
		t.Fatalf("human read exited %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "[REDACTED] [REDACTED]") {
		t.Fatalf("human output was not redacted: %s", stdout)
	}
	if asMap(t, toolCode(t, env, 1, "db_query", "--statement", fmt.Sprintf("SELECT '%s'", testSecret)))["status"] != "error" {
		t.Fatalf("a statement containing the password was accepted")
	}
	entry := asMap(t, asSlice(t, call(t, env, "audit"))[0])
	if entry["approval_id"] != read || entry["row_count"] != float64(1) {
		t.Fatalf("unexpected read audit: %v", entry)
	}
	if _, present := entry["statement"]; present {
		t.Fatalf("audit leaked the statement: %v", entry)
	}
}

func TestPendingReadsAreDeduplicatedAndCanBeDenied(t *testing.T) {
	env := setup(t)
	first := tool(t, env, "db_tables")
	if !reflect.DeepEqual(tool(t, env, "db_tables"), first) {
		t.Fatalf("identical pending reads were not deduplicated")
	}
	id := approveID(t, first)
	asMap(t, call(t, env, "deny", id))
	if asMap(t, call(t, env, "approve", id))["status"] != "denied" {
		t.Fatalf("denied read could still be approved")
	}
	if asMap(t, poll(t, env, "db_tables", id))["status"] != "denied" {
		t.Fatalf("denied read did not stay denied")
	}
	if invoiceStatus(t, env, 42) != "open" {
		t.Fatalf("denied read changed the database")
	}
}

func TestOnceReadGrantIsTiedToTheApprovedRead(t *testing.T) {
	env := setup(t)
	statement := "SELECT id FROM invoices WHERE id = 1"
	approval := approveID(t, tool(t, env, "db_query", "--statement", statement))
	asMap(t, call(t, env, "approve", approval))
	other := asMap(t, tool(t, env, "db_query", "--statement", "SELECT id FROM invoices WHERE id = 2"))
	if other["status"] != "pending" || other["approval_id"] == approval {
		t.Fatalf("a once grant covered a different read: %v", other)
	}
	if !reflect.DeepEqual(asMap(t, poll(t, env, "db_query", approval))["rows"], []any{[]any{float64(1)}}) {
		t.Fatalf("approved read returned the wrong rows")
	}
	if asMap(t, poll(t, env, "db_query", approval))["status"] != "spent" {
		t.Fatalf("once grant was not spent")
	}
}

func TestWriteSupportsCTEAndReturning(t *testing.T) {
	env := setup(t)
	statement := "WITH source AS (SELECT 500 AS id) INSERT INTO invoices(id, status) SELECT id, 'new' FROM source RETURNING id"
	approval := approveID(t, tool(t, env, "db_write", "--statement", statement))
	if asMap(t, call(t, env, "approve", approval, "--statement", statement))["row_count"] != float64(1) {
		t.Fatalf("approval did not return one row")
	}
	if asMap(t, poll(t, env, "db_write", approval))["row_count"] != float64(1) {
		t.Fatalf("stored result did not return one row")
	}
	if invoiceStatus(t, env, 500) != "new" {
		t.Fatalf("returning write did not commit")
	}
}

func TestBlobValuesAreHexAndRedacted(t *testing.T) {
	env := setup(t)
	updateTarget(t, env, "CREATE TABLE blobs (v BLOB)")
	updateTarget(t, env, "INSERT INTO blobs VALUES (?)", []byte(testSecret))
	updateTarget(t, env, "INSERT INTO blobs VALUES (?)", []byte{0x00, 0xff})

	approval := approveID(t, tool(t, env, "db_query", "--statement", "SELECT v FROM blobs ORDER BY rowid"))
	asMap(t, call(t, env, "approve", approval))
	rows := asSlice(t, asMap(t, poll(t, env, "db_query", approval))["rows"])
	if len(rows) != 2 {
		t.Fatalf("expected two blobs, got %v", rows)
	}
	first := asMap(t, asSlice(t, rows[0])[0])
	second := asMap(t, asSlice(t, rows[1])[0])
	if first["hex"] != hex.EncodeToString([]byte("[REDACTED]")) {
		t.Fatalf("blob secret was not redacted: %v", first)
	}
	if second["hex"] != "00ff" {
		t.Fatalf("ordinary blob was not hex encoded: %v", second)
	}
}

func TestOldStoreMigratesAndRejectsLoosePermissions(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "broker.sqlite3")
	t.Setenv("ASIRI_DB_STORE", store)
	db, err := sql.Open("sqlite", fileURI(store))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`
		CREATE TABLE databases (reference TEXT PRIMARY KEY, path TEXT NOT NULL, password TEXT NOT NULL);
		INSERT INTO databases VALUES ('asiri://old/db', '/tmp/old.sqlite3', '');`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := os.Chmod(store, 0o600); err != nil {
		t.Fatal(err)
	}

	list := asSlice(t, call(t, &testEnv{store: store}, "ls"))
	if len(list) != 1 || asMap(t, list[0])["reference"] != "asiri://old/db" {
		t.Fatalf("old store did not migrate: %v", list)
	}
	db, err = sql.Open("sqlite", fileURI(store))
	if err != nil {
		t.Fatal(err)
	}
	var supplied string
	if err := db.QueryRow("SELECT supplied_path FROM databases").Scan(&supplied); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if supplied != "/tmp/old.sqlite3" {
		t.Fatalf("supplied_path was not backfilled: %q", supplied)
	}

	if err := os.Chmod(store, 0o644); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := invoke(t, &testEnv{store: store, path: "/tmp/old.sqlite3"}, "ls")
	if code != 1 || !strings.Contains(stderr, "owner-only") {
		t.Fatalf("loose permissions were accepted: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestDescribeViewMissingTableAndMultipleStatements(t *testing.T) {
	env := setup(t)
	db, err := sql.Open("sqlite", fileURI(env.path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE VIEW open_invoices AS SELECT id, status FROM invoices WHERE status = 'open'"); err != nil {
		t.Fatal(err)
	}
	db.Close()

	approval := approveID(t, tool(t, env, "db_describe", "--table", "open_invoices"))
	asMap(t, call(t, env, "approve", approval))
	rows := asSlice(t, asMap(t, poll(t, env, "db_describe", approval))["rows"])
	names := make([]any, len(rows))
	for i, row := range rows {
		names[i] = asSlice(t, row)[0]
	}
	if !reflect.DeepEqual(names, []any{"id", "status"}) {
		t.Fatalf("unexpected described columns: %v", names)
	}

	missing := approveID(t, tool(t, env, "db_describe", "--table", "absent"))
	asMap(t, call(t, env, "approve", missing))
	if asMap(t, pollCode(t, env, 1, "db_describe", missing))["status"] != "failed" {
		t.Fatalf("missing table did not fail")
	}
	errorResult := asMap(t, toolCode(t, env, 1, "db_query", "--statement", "SELECT 1; SELECT 2"))
	if errorResult["error"] != "One statement per call." {
		t.Fatalf("unexpected multi-statement error: %v", errorResult)
	}
	if _, _, code := invoke(t, env, "add", "dev/sql", "--path", env.path, "--no-password"); code != 1 {
		t.Fatalf("duplicate registration was accepted")
	}
}
