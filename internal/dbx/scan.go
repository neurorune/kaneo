package dbx

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// sqlTimeLayouts are accepted textual timestamp shapes. The first layout also
// accepts any number of fractional digits (including none), because Go's
// parser treats ".999999999" as optional.
var sqlTimeLayouts = []string{
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05.999999999Z07:00",
	"2006-01-02T15:04:05.999999999Z07:00",
	time.RFC3339Nano,
	"2006-01-02",
}

// parseSQLTime parses a stored timestamp and normalizes it to UTC.
func parseSQLTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range sqlTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// normalizeColumn converts a driver value to the Go shape the API expects,
// using the column name first and its declared database type as a fallback.
func normalizeColumn(v any, name, dbType string) any {
	if v == nil {
		return nil
	}
	lname := strings.ToLower(name)
	dtype := strings.ToUpper(dbType)

	if t, ok := v.(time.Time); ok {
		return t.UTC()
	}

	if BoolColumns[lname] || dtype == "BOOLEAN" || dtype == "BOOL" {
		if b, ok := asBool(v); ok {
			return b
		}
	}

	if TimestampColumns[lname] || strings.Contains(dtype, "TIMESTAMP") || strings.Contains(dtype, "DATETIME") || dtype == "DATE" {
		switch x := v.(type) {
		case string:
			if t, ok := parseSQLTime(x); ok {
				return t
			}
		case []byte:
			if t, ok := parseSQLTime(string(x)); ok {
				return t
			}
		}
	}

	if JSONColumns[lname] || dtype == "JSON" || dtype == "JSONB" {
		switch x := v.(type) {
		case string:
			return maybeJSONText(x)
		case []byte:
			return maybeJSONText(string(x))
		}
	}

	switch x := v.(type) {
	case []byte:
		if json.Valid(x) && len(x) > 0 && (x[0] == '{' || x[0] == '[' || x[0] == '"') {
			return json.RawMessage(append([]byte(nil), x...))
		}
		if utf8.Valid(x) {
			return string(x)
		}
		return x
	}
	return v
}

// maybeJSONText returns a RawMessage when s holds a JSON object or array.
func maybeJSONText(s string) any {
	trimmed := strings.TrimSpace(s)
	if trimmed != "" && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid([]byte(trimmed)) {
		return json.RawMessage([]byte(s))
	}
	return s
}

// normalizeAny mirrors the historical normalization for untyped values.
func normalizeAny(v any) any {
	switch x := v.(type) {
	case time.Time:
		return x.UTC()
	case []byte:
		if json.Valid(x) && len(x) > 0 && (x[0] == '{' || x[0] == '[' || x[0] == '"') {
			return json.RawMessage(append([]byte(nil), x...))
		}
		if utf8.Valid(x) {
			return string(x)
		}
		return x
	}
	return v
}

// assignValue copies a driver value into one of the destination types the
// application uses.
func assignValue(dest, src any, column string) error {
	if dest == nil {
		return fmt.Errorf("dbx: Scan destination is nil")
	}
	if scanner, ok := dest.(sql.Scanner); ok {
		return scanner.Scan(src)
	}

	switch d := dest.(type) {
	case *any:
		if column != "" {
			*d = normalizeColumn(src, column, "")
		} else {
			*d = normalizeAny(src)
		}
		return nil
	case *string:
		s, ok := asString(src)
		if !ok {
			return scanError(src, dest)
		}
		*d = s
		return nil
	case *bool:
		b, ok := asBool(src)
		if !ok {
			return scanError(src, dest)
		}
		*d = b
		return nil
	case *int:
		n, ok := asInt64(src)
		if !ok {
			return scanError(src, dest)
		}
		*d = int(n)
		return nil
	case *int32:
		n, ok := asInt64(src)
		if !ok {
			return scanError(src, dest)
		}
		*d = int32(n)
		return nil
	case *int64:
		n, ok := asInt64(src)
		if !ok {
			return scanError(src, dest)
		}
		*d = n
		return nil
	case *float64:
		f, ok := asFloat64(src)
		if !ok {
			return scanError(src, dest)
		}
		*d = f
		return nil
	case *time.Time:
		t, ok := asTime(src)
		if !ok {
			return scanError(src, dest)
		}
		*d = t
		return nil
	case *json.RawMessage:
		if src == nil {
			*d = nil
			return nil
		}
		b, ok := asBytes(src)
		if !ok {
			return scanError(src, dest)
		}
		*d = json.RawMessage(append([]byte(nil), b...))
		return nil
	case *[]byte:
		if src == nil {
			*d = nil
			return nil
		}
		b, ok := asBytes(src)
		if !ok {
			return scanError(src, dest)
		}
		*d = append([]byte(nil), b...)
		return nil
	case *[]string:
		if src == nil {
			*d = nil
			return nil
		}
		switch x := src.(type) {
		case []string:
			*d = append([]string(nil), x...)
			return nil
		case string:
			var out []string
			if err := json.Unmarshal([]byte(x), &out); err != nil {
				return err
			}
			*d = out
			return nil
		case []byte:
			var out []string
			if err := json.Unmarshal(x, &out); err != nil {
				return err
			}
			*d = out
			return nil
		}
		return scanError(src, dest)
	}

	// Generic pointer-to-pointer support (e.g. **int, **bool, **[]string).
	rv := reflect.ValueOf(dest)
	if rv.Kind() == reflect.Ptr && !rv.IsNil() && rv.Elem().Kind() == reflect.Ptr {
		elemType := rv.Elem().Type().Elem()
		if src == nil {
			rv.Elem().SetZero()
			return nil
		}
		elem := reflect.New(elemType)
		if err := assignValue(elem.Interface(), src, column); err != nil {
			return err
		}
		rv.Elem().Set(elem)
		return nil
	}

	return scanError(src, dest)
}

func scanError(src, dest any) error {
	if src == nil {
		return fmt.Errorf("dbx: cannot scan NULL into %T", dest)
	}
	return fmt.Errorf("dbx: cannot scan %T into %T", src, dest)
}

// asString converts textual driver values (and stringers) to string.
func asString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.RawMessage:
		return string(x), true
	case time.Time:
		return formatSQLTime(x), true
	}
	if b, ok := asBytes(v); ok {
		return string(b), true
	}
	return "", false
}

// asBytes converts textual / binary driver values to []byte.
func asBytes(v any) ([]byte, bool) {
	switch x := v.(type) {
	case []byte:
		return x, true
	case json.RawMessage:
		return []byte(x), true
	case string:
		return []byte(x), true
	}
	rv := reflect.ValueOf(v)
	if rv.IsValid() && rv.Kind() == reflect.Slice && rv.Type().Elem().Kind() == reflect.Uint8 {
		return rv.Bytes(), true
	}
	return nil, false
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case int32:
		return int64(x), true
	case int16:
		return int64(x), true
	case int8:
		return int64(x), true
	case uint64:
		return int64(x), true
	case uint32:
		return int64(x), true
	case float64:
		return int64(x), true
	case float32:
		return int64(x), true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n, err == nil
	case []byte:
		n, err := strconv.ParseInt(strings.TrimSpace(string(x)), 10, 64)
		return n, err == nil
	}
	return 0, false
}

func asBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case int64:
		return x != 0, true
	case int:
		return x != 0, true
	case int32:
		return x != 0, true
	case float64:
		return x != 0, true
	case string:
		return parseBoolString(x)
	case []byte:
		return parseBoolString(string(x))
	}
	return false, false
}

func parseBoolString(s string) (bool, bool) {
	s = strings.TrimSpace(s)
	if b, err := strconv.ParseBool(s); err == nil {
		return b, true
	}
	switch s {
	case "0":
		return false, true
	case "1":
		return true, true
	case "t", "T":
		return true, true
	case "f", "F":
		return false, true
	}
	return false, false
}

func asFloat64(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	case []byte:
		f, err := strconv.ParseFloat(strings.TrimSpace(string(x)), 64)
		return f, err == nil
	}
	return 0, false
}

func asTime(v any) (time.Time, bool) {
	switch x := v.(type) {
	case time.Time:
		return x.UTC(), true
	case string:
		return parseSQLTime(x)
	case []byte:
		return parseSQLTime(string(x))
	}
	return time.Time{}, false
}
