package asiridb

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

const usage = `asiri-db: use a named SQLite database with local approval

  asiri-db add NAME [--path FILE] [--no-password]
  asiri-db ls
  asiri-db run db [--write] --reason REASON REFERENCE [-- SQL]
  asiri-db tool OPERATION [REFERENCE --reason REASON] [--statement SQL] [--table TABLE] [--approval-id ID]
  asiri-db approve APPROVAL_ID [--duration once|15m|1h] [--statement SQL]
  asiri-db deny APPROVAL_ID
  asiri-db pending [APPROVAL_ID]
  asiri-db revoke REFERENCE
  asiri-db audit

Reads need a one-use or timed approval. Writes need approval for their exact SQL.
`

type parsedArgs struct {
	positionals []string
	flags       map[string]string
}

func parseArgs(args []string, valueFlags map[string]bool) (*parsedArgs, error) {
	parsed := &parsedArgs{flags: map[string]string{}}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return nil, fail("Invalid command or arguments. Use --help for usage.")
		}
		if strings.HasPrefix(arg, "--") {
			name := arg[2:]
			value := ""
			hasValue := false
			if index := strings.IndexByte(name, '='); index >= 0 {
				value = name[index+1:]
				name = name[:index]
				hasValue = true
			}
			if name == "help" {
				parsed.flags["help"] = "true"
				continue
			}
			takesValue, known := valueFlags[name]
			if !known {
				return nil, fail("Invalid command or arguments. Use --help for usage.")
			}
			if takesValue {
				if !hasValue {
					if i+1 >= len(args) {
						return nil, fail("Invalid command or arguments. Use --help for usage.")
					}
					i++
					value = args[i]
				}
			} else if hasValue {
				return nil, fail("Invalid command or arguments. Use --help for usage.")
			} else {
				value = "true"
			}
			parsed.flags[name] = value
			continue
		}
		if arg == "-h" {
			parsed.flags["help"] = "true"
			continue
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			return nil, fail("Invalid command or arguments. Use --help for usage.")
		}
		parsed.positionals = append(parsed.positionals, arg)
	}
	return parsed, nil
}

func hasHelp(args []string) bool {
	for _, arg := range args {
		if arg == "--" {
			return false
		}
		if arg == "-h" || arg == "--help" {
			return true
		}
	}
	return false
}

func indexOf(args []string, value string) int {
	for i, arg := range args {
		if arg == value {
			return i
		}
	}
	return -1
}

// Run executes one CLI call and returns its exit code. main is a thin wrapper
// so tests can exercise the same path without a subprocess.
func Run(argv []string, stdout, stderr io.Writer) int {
	argv = append([]string(nil), argv...)
	if hasHelp(argv) {
		fmt.Fprint(stdout, usage)
		return 0
	}
	if len(argv) == 0 {
		fmt.Fprint(stderr, "Invalid command or arguments. Use --help for usage.\n")
		return 1
	}

	haveSQL := false
	sqlArg := ""
	if argv[0] == "run" {
		if separator := indexOf(argv, "--"); separator >= 0 {
			if len(argv) != separator+2 {
				fmt.Fprint(stderr, "Pass exactly one SQL argument after --.\n")
				return 1
			}
			haveSQL = true
			sqlArg = argv[separator+1]
			argv = argv[:separator]
		}
	}
	command := argv[0]
	rest := argv[1:]

	valueFlags := map[string]bool{}
	switch command {
	case "add":
		valueFlags["path"] = true
		valueFlags["no-password"] = false
	case "ls":
	case "run":
		valueFlags["write"] = false
		valueFlags["reason"] = true
	case "tool":
		valueFlags["reason"] = true
		valueFlags["table"] = true
		valueFlags["statement"] = true
		valueFlags["approval-id"] = true
	case "approve":
		valueFlags["duration"] = true
		valueFlags["statement"] = true
	case "deny", "pending":
	case "revoke":
	case "audit":
	default:
		fmt.Fprint(stderr, "Invalid command or arguments. Use --help for usage.\n")
		return 1
	}

	args, err := parseArgs(rest, valueFlags)
	if err != nil {
		return finish(command, nil, err, stdout, stderr)
	}
	if args.flags["help"] == "true" {
		fmt.Fprint(stdout, usage)
		return 0
	}

	store, err := DefaultStore()
	if err != nil {
		return finish(command, nil, err, stdout, stderr)
	}
	broker := NewBroker(store)
	ctx := context.Background()

	var result any
	switch command {
	case "add":
		result, err = cmdAdd(ctx, broker, args, stdout, stderr)
	case "ls":
		result, err = cmdNoArgs(args, func() (any, error) { return broker.List(ctx) })
	case "run":
		result, err = cmdRun(ctx, broker, args, haveSQL, sqlArg)
	case "tool":
		result, err = cmdTool(ctx, broker, args)
	case "approve":
		result, err = cmdApprove(ctx, broker, args, stderr)
	case "deny":
		result, err = cmdOneArg(args, func(id string) (any, error) { return broker.Deny(ctx, id) })
	case "pending":
		result, err = cmdPending(ctx, broker, args)
	case "revoke":
		result, err = cmdOneArg(args, func(reference string) (any, error) { return broker.Revoke(ctx, reference) })
	case "audit":
		result, err = cmdNoArgs(args, func() (any, error) { return broker.Audit(ctx) })
	}
	return finish(command, result, err, stdout, stderr)
}

func finish(command string, result any, err error, stdout, stderr io.Writer) int {
	if err != nil {
		if command == "tool" {
			printJSON(stdout, map[string]any{"status": "error", "error": err.Error()})
		} else {
			fmt.Fprintln(stderr, err.Error())
		}
		return 1
	}
	if command == "run" {
		showRun(stdout, stderr, result)
	} else {
		printJSON(stdout, result)
	}
	if value, ok := result.(map[string]any); ok && value["status"] == "failed" {
		return 1
	}
	return 0
}

func cmdNoArgs(args *parsedArgs, call func() (any, error)) (any, error) {
	if len(args.positionals) != 0 {
		return nil, fail("Invalid command or arguments. Use --help for usage.")
	}
	return call()
}

func cmdOneArg(args *parsedArgs, call func(string) (any, error)) (any, error) {
	if len(args.positionals) != 1 {
		return nil, fail("Invalid command or arguments. Use --help for usage.")
	}
	return call(args.positionals[0])
}

func cmdAdd(ctx context.Context, broker *Broker, args *parsedArgs, stdout, stderr io.Writer) (any, error) {
	if len(args.positionals) != 1 {
		return nil, fail("Invalid command or arguments. Use --help for usage.")
	}
	path := args.flags["path"]
	if path == "" {
		if !stdinIsTerminal() {
			return nil, fail("Pass --path when adding a database without a terminal.")
		}
		fmt.Fprint(stdout, "SQLite file: ")
		line, err := readLine()
		if err != nil {
			return nil, err
		}
		path = line
	}
	password := ""
	if args.flags["no-password"] != "true" {
		if !stdinIsTerminal() {
			return nil, fail("A terminal is required for the password prompt. For SQLite, use --no-password.")
		}
		fmt.Fprint(stderr, "Password (leave empty for SQLite): ")
		raw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return nil, fail("A terminal is required for the password prompt. For SQLite, use --no-password.")
		}
		password = string(raw)
	}
	return broker.Add(ctx, args.positionals[0], path, password)
}

func cmdRun(ctx context.Context, broker *Broker, args *parsedArgs, haveSQL bool, sqlArg string) (any, error) {
	if len(args.positionals) != 2 || args.positionals[0] != "db" {
		return nil, fail("Invalid command or arguments. Use --help for usage.")
	}
	reason, ok := args.flags["reason"]
	if !ok {
		return nil, fail("Invalid command or arguments. Use --help for usage.")
	}
	write := args.flags["write"] == "true"
	reference := args.positionals[1]
	if write && !haveSQL {
		return nil, fail("--write requires a statement after --.")
	}
	operation := "db_tables"
	var statement *string
	if haveSQL {
		statement = &sqlArg
		if write {
			operation = "db_write"
		} else {
			operation = "db_query"
		}
	}
	return broker.Request(ctx, operation, reference, reason, statement, nil)
}

func cmdTool(ctx context.Context, broker *Broker, args *parsedArgs) (any, error) {
	if len(args.positionals) == 0 {
		return nil, fail("Invalid command or arguments. Use --help for usage.")
	}
	operation := args.positionals[0]
	if !toolOperations[operation] {
		return nil, fail("Invalid command or arguments. Use --help for usage.")
	}
	if id, ok := args.flags["approval-id"]; ok {
		if len(args.positionals) != 1 {
			return nil, fail("Pass only the tool name and --approval-id to resume a request.")
		}
		for _, name := range []string{"reason", "table", "statement"} {
			if _, present := args.flags[name]; present {
				return nil, fail("Pass only the tool name and --approval-id to resume a request.")
			}
		}
		return broker.Result(ctx, operation, id)
	}
	if len(args.positionals) != 2 {
		return nil, fail("A reference and --reason are required.")
	}
	reason, ok := args.flags["reason"]
	if !ok {
		return nil, fail("A reference and --reason are required.")
	}
	table, hasTable := args.flags["table"]
	statement, hasStatement := args.flags["statement"]
	if hasTable != (operation == "db_describe") || (hasTable && table == "") {
		return nil, fail("--table is required for db_describe only.")
	}
	if hasStatement != (operation == "db_query" || operation == "db_write") {
		return nil, fail("--statement is required for db_query and db_write only.")
	}
	var tablePtr, statementPtr *string
	if hasTable {
		tablePtr = &table
	}
	if hasStatement {
		statementPtr = &statement
	}
	return broker.Request(ctx, operation, args.positionals[1], reason, statementPtr, tablePtr)
}

func cmdApprove(ctx context.Context, broker *Broker, args *parsedArgs, stderr io.Writer) (any, error) {
	if len(args.positionals) != 1 {
		return nil, fail("Invalid command or arguments. Use --help for usage.")
	}
	id := args.positionals[0]
	duration := "once"
	if value, ok := args.flags["duration"]; ok {
		duration = value
	}
	if _, ok := durations[duration]; !ok {
		return nil, fail("Invalid command or arguments. Use --help for usage.")
	}
	var confirmed *string
	if value, ok := args.flags["statement"]; ok {
		confirmed = &value
	}
	details, err := broker.Pending(ctx, id)
	if err != nil {
		return nil, err
	}
	if approval, ok := details.(map[string]any); ok && approval["operation"] == "db_write" {
		if duration != "once" {
			return nil, fail("Writes can only be approved once.")
		}
		printJSON(stderr, approval)
		if confirmed == nil {
			if !stdinIsTerminal() {
				return nil, fail("Confirm this write in a terminal or pass its exact SQL with --statement.")
			}
			fmt.Fprint(stderr, "Allow this exact statement once? [y/N] ")
			line, err := readLine()
			if err != nil {
				return nil, err
			}
			if strings.ToLower(strings.TrimSpace(line)) != "y" {
				return status("pending", id), nil
			}
			statement, _ := approval["statement"].(string)
			confirmed = &statement
		}
	}
	return broker.Approve(ctx, id, duration, confirmed)
}

func cmdPending(ctx context.Context, broker *Broker, args *parsedArgs) (any, error) {
	switch len(args.positionals) {
	case 0:
		return broker.Pending(ctx, "")
	case 1:
		return broker.Pending(ctx, args.positionals[0])
	default:
		return nil, fail("Invalid command or arguments. Use --help for usage.")
	}
}

func stdinIsTerminal() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

func readLine() (string, error) {
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func printJSON(w io.Writer, value any) {
	encoded, err := marshalJSON(value)
	if err != nil {
		encoded = []byte(`{"status":"error","error":"Could not encode the result."}`)
	}
	_, _ = w.Write(append(encoded, '\n'))
}

func marshalJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buffer.Bytes(), "\n"), nil
}

func showRun(stdout, stderr io.Writer, result any) {
	value, ok := result.(map[string]any)
	if !ok {
		printJSON(stdout, result)
		return
	}
	if value["status"] == "pending" {
		fmt.Fprintf(stderr, "Pending approval: asiri-db approve %v\n", value["approval_id"])
		return
	}
	rows, ok := value["rows"].([]any)
	if !ok {
		printJSON(stdout, value)
		return
	}
	columns, _ := value["columns"].([]any)
	fmt.Fprintln(stdout, joinJSON(columns))
	for _, row := range rows {
		if values, ok := row.([]any); ok {
			fmt.Fprintln(stdout, joinJSON(values))
		}
	}
	if truncated, _ := value["truncated"].(bool); truncated {
		fmt.Fprintf(stdout, "More rows exist; showing %v.\n", value["row_count"])
	}
}

func joinJSON(values []any) string {
	parts := make([]string, len(values))
	for i, value := range values {
		encoded, err := marshalJSON(value)
		if err != nil {
			encoded = []byte("null")
		}
		parts[i] = string(encoded)
	}
	return strings.Join(parts, "\t")
}
