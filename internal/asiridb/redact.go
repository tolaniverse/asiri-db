package asiridb

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// Redactor removes every registered connection path, file URI, and optional
// password before a value leaves the broker.
type Redactor struct {
	strings []string
	bytes   [][]byte
}

func newRedactor(ctx context.Context, q queryer) (*Redactor, error) {
	rows, err := q.QueryContext(ctx, "SELECT path, supplied_path, password FROM databases")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	secrets := map[string]struct{}{}
	for rows.Next() {
		var path, supplied, password string
		if err := rows.Scan(&path, &supplied, &password); err != nil {
			return nil, err
		}
		for _, location := range []string{path, supplied} {
			if location == "" {
				continue
			}
			secrets[location] = struct{}{}
			uri := fileURI(location)
			secrets[uri] = struct{}{}
			secrets[uri+"?mode=ro"] = struct{}{}
			secrets[uri+"?mode=rw"] = struct{}{}
		}
		if password != "" {
			secrets[password] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ordered := make([]string, 0, len(secrets))
	for secret := range secrets {
		if secret != "" {
			ordered = append(ordered, secret)
		}
	}
	sort.Slice(ordered, func(i, j int) bool {
		if len(ordered[i]) != len(ordered[j]) {
			return len(ordered[i]) > len(ordered[j])
		}
		return ordered[i] < ordered[j]
	})
	r := &Redactor{strings: ordered}
	for _, secret := range ordered {
		r.bytes = append(r.bytes, []byte(secret))
	}
	return r, nil
}

func (r *Redactor) CleanString(value string) string {
	for _, secret := range r.strings {
		value = strings.ReplaceAll(value, secret, "[REDACTED]")
	}
	return value
}

// CleanBytes always returns a JSON-safe hex object, so a BLOB never relies on
// Go's base64 encoder or on there being a registered secret.
func (r *Redactor) CleanBytes(value []byte) map[string]string {
	clean := value
	for _, secret := range r.bytes {
		clean = bytes.ReplaceAll(clean, secret, []byte("[REDACTED]"))
	}
	return map[string]string{"hex": hex.EncodeToString(clean)}
}

func (r *Redactor) CleanValue(value any) any {
	switch v := value.(type) {
	case nil:
		return nil
	case []byte:
		return r.CleanBytes(v)
	case string:
		return r.CleanString(v)
	case int64:
		text := fmt.Sprint(v)
		if clean := r.CleanString(text); clean != text {
			return "[REDACTED]"
		}
		return v
	case float64:
		if math.IsNaN(v) {
			return "nan"
		}
		if math.IsInf(v, 1) {
			return "inf"
		}
		if math.IsInf(v, -1) {
			return "-inf"
		}
		text := fmt.Sprint(v)
		if clean := r.CleanString(text); clean != text {
			return "[REDACTED]"
		}
		return v
	case time.Time:
		return r.CleanString(v.Format(time.RFC3339Nano))
	default:
		return r.CleanString(fmt.Sprint(v))
	}
}
