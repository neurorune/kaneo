package dbx

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// sqliteTimeLayout is a fixed width UTC timestamp with milliseconds. It sorts
// lexicographically and matches strftime('%Y-%m-%d %H:%M:%f','now').
const sqliteTimeLayout = "2006-01-02 15:04:05.000"

// translate rewrites PostgreSQL-flavoured SQL to SQLite and reorders /
// converts arguments for the placeholders actually used.
func translate(query string, args []any) (string, []any, error) {
	var b strings.Builder
	b.Grow(len(query) + 16)
	newArgs := make([]any, 0, len(args))
	sawPlaceholder := false

	for i := 0; i < len(query); {
		switch c := query[i]; {
		case c == '\'':
			j := skipQuoted(query, i, '\'')
			b.WriteString(query[i:j])
			i = j
		case c == '"':
			j := skipQuoted(query, i, '"')
			b.WriteString(query[i:j])
			i = j
		case c == '`':
			j := skipQuoted(query, i, '`')
			b.WriteString(query[i:j])
			i = j
		case c == '-' && i+1 < len(query) && query[i+1] == '-':
			j := strings.IndexByte(query[i:], '\n')
			if j < 0 {
				j = len(query)
			} else {
				j += i + 1
			}
			b.WriteString(query[i:j])
			i = j
		case c == '/' && i+1 < len(query) && query[i+1] == '*':
			j := strings.Index(query[i+2:], "*/")
			if j < 0 {
				j = len(query)
			} else {
				j += i + 4
			}
			b.WriteString(query[i:j])
			i = j
		case c == '$':
			if i+1 < len(query) && isDigit(query[i+1]) {
				j := i + 1
				for j < len(query) && isDigit(query[j]) {
					j++
				}
				n, _ := strconv.Atoi(query[i+1 : j])
				if n < 1 || n > len(args) {
					return "", nil, fmt.Errorf("dbx: missing argument for placeholder $%d", n)
				}
				arg, err := convertArg(args[n-1])
				if err != nil {
					return "", nil, err
				}
				newArgs = append(newArgs, arg)
				b.WriteByte('?')
				sawPlaceholder = true
				i = j
				continue
			}
			if j, ok := dollarQuoteEnd(query, i); ok {
				b.WriteString(query[i:j])
				i = j
				continue
			}
			b.WriteByte(c)
			i++
		default:
			j := i
			for j < len(query) && !isSpecialAt(query, j) {
				j++
			}
			if j == i {
				b.WriteByte(query[i])
				i++
				continue
			}
			b.WriteString(rewritePlain(query[i:j]))
			i = j
		}
	}

	if !sawPlaceholder {
		// Leave native "?" queries alone but still normalize the arguments.
		converted := make([]any, len(args))
		for i, a := range args {
			v, err := convertArg(a)
			if err != nil {
				return "", nil, err
			}
			converted[i] = v
		}
		return b.String(), converted, nil
	}
	return b.String(), newArgs, nil
}

func isSpecialAt(s string, i int) bool {
	switch s[i] {
	case '\'', '"', '`', '$':
		return true
	case '-':
		return i+1 < len(s) && s[i+1] == '-'
	case '/':
		return i+1 < len(s) && s[i+1] == '*'
	}
	return false
}

// skipQuoted returns the index just past a quoted run starting at i.
func skipQuoted(s string, i int, quote byte) int {
	j := i + 1
	for j < len(s) {
		if s[j] == quote {
			if j+1 < len(s) && s[j+1] == quote { // doubled quote
				j += 2
				continue
			}
			return j + 1
		}
		j++
	}
	return len(s)
}

// dollarQuoteEnd recognizes PostgreSQL dollar-quoted strings such as $$...$$
// or $tag$...$tag$.
func dollarQuoteEnd(s string, i int) (int, bool) {
	j := i + 1
	for j < len(s) && s[j] != '$' {
		c := s[j]
		if !isLetter(c) && !isDigit(c) && c != '_' {
			return 0, false
		}
		j++
	}
	if j >= len(s) {
		return 0, false
	}
	tag := s[i : j+1]
	if len(tag) > 2 && !isLetter(tag[1]) && tag[1] != '_' {
		return 0, false
	}
	k := strings.Index(s[j+1:], tag)
	if k < 0 {
		return 0, false
	}
	return j + 1 + k + len(tag), true
}

// rewritePlain applies the dialect rewrites to a stretch of SQL that contains
// no quotes, comments or placeholders.
func rewritePlain(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c == ':' && i+1 < len(s) && s[i+1] == ':' {
			if end, ok := parseCast(s, i); ok {
				i = end
				continue
			}
			b.WriteByte(c)
			i++
			continue
		}
		if isLetter(c) || c == '_' {
			j := i + 1
			for j < len(s) && (isLetter(s[j]) || isDigit(s[j]) || s[j] == '_') {
				j++
			}
			word := s[i:j]
			switch strings.ToLower(word) {
			case "ilike":
				b.WriteString("like")
			case "now", "statement_timestamp":
				if end, ok := emptyCallEnd(s, j); ok {
					b.WriteString("strftime('%Y-%m-%d %H:%M:%f','now')")
					i = end
					continue
				}
				b.WriteString(word)
			case "gen_random_uuid":
				if end, ok := emptyCallEnd(s, j); ok {
					b.WriteString("lower(hex(randomblob(16)))")
					i = end
					continue
				}
				b.WriteString(word)
			default:
				b.WriteString(word)
			}
			i = j
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

// emptyCallEnd reports whether s[j:] (after optional spaces) is exactly "()".
func emptyCallEnd(s string, j int) (int, bool) {
	for j < len(s) && s[j] == ' ' {
		j++
	}
	if j >= len(s) || s[j] != '(' {
		return 0, false
	}
	j++
	for j < len(s) && s[j] == ' ' {
		j++
	}
	if j >= len(s) || s[j] != ')' {
		return 0, false
	}
	return j + 1, true
}

// parseCast parses a PostgreSQL cast starting at the "::" at i and returns the
// index just past the type expression.
func parseCast(s string, i int) (int, bool) {
	j := i + 2
	for j < len(s) && s[j] == ' ' {
		j++
	}
	start := j
	for j < len(s) && (isLetter(s[j]) || isDigit(s[j]) || s[j] == '_') {
		j++
	}
	if j == start {
		return i, false
	}
	typ := strings.ToLower(s[start:j])

	for {
		progress := false

		// optional precision, e.g. numeric(10,2)
		k := j
		for k < len(s) && s[k] == ' ' {
			k++
		}
		if k < len(s) && s[k] == '(' {
			depth := 0
			for ; k < len(s); k++ {
				switch s[k] {
				case '(':
					depth++
				case ')':
					depth--
					if depth == 0 {
						k++
						j = k
						progress = true
					}
				}
				if progress {
					break
				}
			}
			if progress {
				continue
			}
		}

		// array suffix, e.g. text[]
		if k < len(s) && s[k] == '[' {
			if e := strings.IndexByte(s[k:], ']'); e >= 0 {
				j = k + e + 1
				continue
			}
		}

		// multi-word type names
		if k < len(s) && (isLetter(s[k]) || s[k] == '_') {
			wstart := k
			m := k
			for m < len(s) && (isLetter(s[m]) || s[m] == '_') {
				m++
			}
			word := strings.ToLower(s[wstart:m])
			switch {
			case (typ == "timestamp" || typ == "time") && (word == "with" || word == "without"):
				n := m
				for n < len(s) && s[n] == ' ' {
					n++
				}
				ts := n
				for n < len(s) && isLetter(s[n]) {
					n++
				}
				if strings.ToLower(s[ts:n]) == "time" {
					n2 := n
					for n2 < len(s) && s[n2] == ' ' {
						n2++
					}
					zs := n2
					for n2 < len(s) && isLetter(s[n2]) {
						n2++
					}
					if strings.ToLower(s[zs:n2]) == "zone" {
						j = n2
						progress = true
					}
				}
			case typ == "double" && word == "precision":
				j = m
				progress = true
			case typ == "character" && word == "varying":
				j = m
				progress = true
			}
		}

		if !progress {
			break
		}
	}
	return j, true
}

func isLetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// convertArg converts a Go value into something SQLite can bind.
func convertArg(v any) (any, error) {
	if v == nil {
		return nil, nil
	}
	switch x := v.(type) {
	case time.Time:
		return formatSQLTime(x), nil
	case *time.Time:
		if x == nil {
			return nil, nil
		}
		return formatSQLTime(*x), nil
	case bool:
		return boolToInt(x), nil
	case *bool:
		if x == nil {
			return nil, nil
		}
		return boolToInt(*x), nil
	case []string:
		if x == nil {
			return nil, nil
		}
		b, err := json.Marshal(x)
		if err != nil {
			return nil, err
		}
		return string(b), nil
	case json.RawMessage:
		if x == nil {
			return nil, nil
		}
		return string(x), nil
	case *json.RawMessage:
		if x == nil {
			return nil, nil
		}
		return string(*x), nil
	case []byte:
		return x, nil
	case *[]byte:
		if x == nil {
			return nil, nil
		}
		return *x, nil
	case string:
		return x, nil
	case *string:
		if x == nil {
			return nil, nil
		}
		return *x, nil
	}

	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Ptr:
		if rv.IsNil() {
			return nil, nil
		}
		return convertArg(rv.Elem().Interface())
	case reflect.Bool:
		return boolToInt(rv.Bool()), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int(), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return int64(rv.Uint()), nil
	case reflect.Float32, reflect.Float64:
		return rv.Float(), nil
	case reflect.String:
		return rv.String(), nil
	case reflect.Slice:
		elem := rv.Type().Elem()
		switch elem.Kind() {
		case reflect.Uint8:
			return rv.Bytes(), nil
		case reflect.String:
			if rv.IsNil() {
				return nil, nil
			}
			out := make([]string, rv.Len())
			for i := range out {
				out[i] = rv.Index(i).String()
			}
			b, err := json.Marshal(out)
			if err != nil {
				return nil, err
			}
			return string(b), nil
		}
	}
	return v, nil
}

func boolToInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// formatSQLTime renders t as a fixed width UTC string with milliseconds.
func formatSQLTime(t time.Time) string {
	return t.UTC().Truncate(time.Millisecond).Format(sqliteTimeLayout)
}
