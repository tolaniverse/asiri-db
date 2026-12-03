# Asiri DB

Use a named SQLite database from a terminal or a local JSON tool. Reads need a
one-use or timed approval. Each write needs approval for its exact SQL.

This is the standalone MVP slice. Asiri, Rex, the vault, and MCP are not
connected yet.

## Build

Requires Go 1.26+.

```sh
go build -o asiri-db ./cmd/asiri-db
./asiri-db --help
```

Or install the command into `$GOBIN`:

```sh
go install ./cmd/asiri-db
```

The SQLite engine is the pure-Go `modernc.org/sqlite` driver, so the binary does
not need cgo or a system SQLite library.

## Terminal

Register an existing SQLite file. Press Enter at the password prompt for plain
SQLite, or use `--no-password` to skip the prompt.

```sh
asiri-db add dev/sql --path ./invoices.sqlite3
asiri-db ls
asiri-db run db --reason "list tables" asiri://dev/sql
```

Use the approval ID from the pending response. Approve with `--duration once`
(the default), `15m`, or `1h`. Rerun the read after approval.

```sh
asiri-db approve <approval-id> --duration 15m
asiri-db run db --reason "open invoices" asiri://dev/sql -- "select id, status from invoices"
asiri-db run db --write --reason "mark invoice 42 paid" asiri://dev/sql -- "update invoices set status = 'paid' where id = 42"
```

For a write, `approve <approval-id>` prints the reference, reason, and exact SQL
before asking for confirmation. Approval runs the write immediately. `pending`
lists requests, `deny <approval-id>` denies one, `revoke asiri://dev/sql` ends
read grants and cancels pending requests, and `audit` shows execution records.

## JSON tools

| Tool | First call |
| --- | --- |
| `db_tables` | `tool db_tables REFERENCE --reason REASON` |
| `db_describe` | `tool db_describe REFERENCE --reason REASON --table TABLE` |
| `db_query` | `tool db_query REFERENCE --reason REASON --statement SQL` |
| `db_write` | `tool db_write REFERENCE --reason REASON --statement SQL` |

A pending call returns `{"status":"pending","approval_id":"..."}` on standard
output and exits 0. Show the owner the `asiri-db approve <approval-id>` command.
After they act, call `asiri-db tool TOOL --approval-id ID` to use the approved
read or retrieve the write result.

- A once read grant is tied to the approved read and is spent on use.
- A timed grant covers any read of that database until it expires.
- A write approval runs that exact statement once; the result is stored and can
  be fetched again by approval ID.
- Reads return at most 100 rows with a `truncated` flag; writes return the
  affected row count.
- `db_tables` lists tables and virtual tables, not views. Views can still be
  described and queried.

Errors are JSON on standard output for tools and exit 1. For example:
`{"status":"error","error":"One statement per call."}`.

## MVP requirements

| ID | Status | Evidence |
| --- | --- | --- |
| R1 | Done | `add`/`ls`; references are `asiri://<env>/<name>`; `ls` shows only name and `sqlite` |
| R2 | Done | pending read, then `approve --duration once\|15m\|1h` |
| R3 | Done | a timed grant serves later reads of the same reference without a prompt |
| R4 | Done | a once grant returns `spent` after its first use |
| R5 | Done | every write creates a new approval; approval runs the exact stored statement |
| R6 | Done | read grants never match writes; a second approval of a write does not re-run it |
| R7 | Done | SQLite's parser plus a lexical boundary check refuse a second statement; `EXPLAIN` validates before approval |
| R8 | Done | leading keyword plus SQLite authorizer: reads cannot mutate, writes cannot change schema |
| R9 | Done | 100-row cap and `truncated` in every read result |
| R10 | Done | no path or password in output; rows, reasons, and columns are scrubbed |
| R11 | Done | audit stores reference, operation, SHA-256 fingerprint, row count, approval ID, outcome |
| R12 | Done | `revoke` marks pending and live grants `revoked` |
| R13 | Done | terminal and JSON tools call the same `Broker` |
| R14 | Done | SQLite is the only engine |

R15–R21 are later work and are not implemented.

## Design

The code is a small facade over four boundaries:

| Piece | Responsibility |
| --- | --- |
| `Broker` | registration, approvals, grants, audit, and the write claim |
| `engine` | opens a target, installs the read/write policy, validates, reads, writes |
| `Redactor` | removes every registered path, file URI, and optional password |
| `Run` | parses the CLI and renders human or JSON output |

An approval is a state machine:

```mermaid
stateDiagram-v2
    [*] --> pending
    pending --> once: approve read
    pending --> timed: approve read --duration 15m/1h
    pending --> denied: deny
    pending --> revoked: revoke
    once --> spent: first use
    once --> revoked: revoke
    timed --> expired: window ends
    timed --> revoked: revoke
    pending --> running: approve write
    running --> completed: write succeeds
    running --> failed: write fails
```

For a write, the broker commits `running` in its own state transaction before
opening the target. A second concurrent approval therefore sees `running` and
cannot run the statement again. A crash between the claim and recording the
result leaves `running` with an unknown outcome; the broker never retries it
automatically.

The target is opened read-only for reads and with an immediate transaction for
writes. SQLite's authorizer denies DDL, `ATTACH`, `PRAGMA`, transactions, and
`load_extension` for user SQL. Reads use a five-second context deadline and stop
after 100 rows.

The driver executes every statement in a SQL string. The broker therefore checks
the statement boundary with a SQLite-lexical scanner (strings, quoted
identifiers, and comments included) before sending the single statement to
`EXPLAIN` and execution. This check is part of the security policy, not just
input hygiene.

## State

The state file defaults to
`${XDG_STATE_HOME:-$HOME/.local/state}/asiri-db/broker.sqlite3`. Set
`ASIRI_DB_STORE` to override it. State is local and unencrypted. Plain SQLite
does not authenticate with a password; an optional stored value is used to
verify output redaction. The store must be an owner-only regular file (0600),
and the broker refuses symlinks, other owners, and group/other permissions.

Both entry points use the same SQL policy. The broker serializes grant use and
revocation in its state database. Audit records have a SHA-256 statement
fingerprint rather than raw SQL.

## Tests

```sh
go test ./...
go test -race ./...
```

The tests cover pending/once/timed reads, expiry, revoke, denial, dedupe, exact
write approval, concurrent double approval, read/write policy, the row cap,
redaction, blob encoding, views and missing tables, CTE and `RETURNING` writes,
duplicate registration, and store migration plus owner-only permissions.

## License

Apache-2.0. See `LICENSE`.
