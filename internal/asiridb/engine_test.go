package asiridb

import "testing"

func TestSingleStatementBoundary(t *testing.T) {
	tests := []struct {
		name       string
		sql        string
		statements int
	}{
		{"plain", "SELECT 1", 1},
		{"trailing semicolon", "SELECT 1;", 1},
		{"double semicolon", "SELECT 1;;", 1},
		{"leading semicolon", "; SELECT 1", 1},
		{"two statements", "SELECT 1; SELECT 2", 2},
		{"two with comments", "SELECT 1; -- comment\nSELECT 2", 2},
		{"semicolon in string", "SELECT ';' AS value", 1},
		{"escaped quote", "SELECT 'it''s; fine' AS value", 1},
		{"semicolon in identifier", `SELECT 1 AS ";"`, 1},
		{"semicolon in bracket identifier", "SELECT 1 AS [;]", 1},
		{"semicolon in backtick identifier", "SELECT 1 AS `;`", 1},
		{"semicolon in line comment", "SELECT 1 -- ;\n", 1},
		{"semicolon in block comment", "SELECT 1 /* ; */", 1},
		{"leading block comment", "/* read; only */ SELECT 1", 1},
		{"comment only", "-- nothing here", 0},
		{"block comment only", "/* nothing here */", 0},
		{"unterminated block comment", "SELECT 1 /* ;", 1},
		{"trailing line comment", "SELECT 1; -- trailing comment", 1},
		{"write with cte", "WITH c AS (SELECT 1) DELETE FROM t;", 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := len(splitStatements(test.sql))
			if got != test.statements {
				t.Fatalf("splitStatements(%q) returned %d statements, want %d: %v",
					test.sql, got, test.statements, splitStatements(test.sql))
			}
		})
	}
}

func TestSingleStatementError(t *testing.T) {
	if _, err := singleStatement("SELECT 1; SELECT 2"); err == nil || err.Error() != "One statement per call." {
		t.Fatalf("unexpected boundary error: %v", err)
	}
}

func TestLeadingKeywordSkipsComments(t *testing.T) {
	tests := map[string]string{
		"SELECT 1":       "select",
		"  \t\nselect 1": "select",
		"-- one\n-- two\nWITH c AS (SELECT 1) SELECT 1": "with",
		"/* one */ /* two */ DELETE FROM t":             "delete",
		"/* unterminated":                               "",
		"":                                              "",
	}
	for sql, want := range tests {
		if got := leadingKeyword(sql); got != want {
			t.Fatalf("leadingKeyword(%q) = %q, want %q", sql, got, want)
		}
	}
}

func TestWrongWriteIsRejected(t *testing.T) {
	if err := checkStatementShape("db_write", "WITH c AS (SELECT 1) SELECT * FROM c"); err != nil {
		t.Fatalf("WITH is allowed by the first check; the mutation check follows: %v", err)
	}
	if err := checkStatementShape("db_write", "SELECT 1"); err == nil {
		t.Fatalf("SELECT was accepted as a write")
	}
	if err := checkStatementShape("db_query", "DELETE FROM t"); err == nil {
		t.Fatalf("DELETE was accepted as a read")
	}
	if err := checkStatementShape("db_write", "DROP TABLE t"); err == nil {
		t.Fatalf("DROP was accepted as a write")
	}
}
