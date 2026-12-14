// Package httpx contains small HTTP helpers shared by every API module.
package httpx

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const MaxBody = 25 << 20 // 25 MiB, same as upstream client_max_body_size

var statusCodes = map[int]string{
	400: "BAD_REQUEST",
	401: "UNAUTHORIZED",
	402: "PAYMENT_REQUIRED",
	403: "FORBIDDEN",
	404: "NOT_FOUND",
	408: "REQUEST_TIMEOUT",
	409: "CONFLICT",
	413: "PAYLOAD_TOO_LARGE",
	414: "URI_TOO_LONG",
	422: "UNPROCESSABLE_ENTITY",
	429: "RATE_LIMITED",
	500: "INTERNAL_SERVER_ERROR",
	502: "BAD_GATEWAY",
	503: "SERVICE_UNAVAILABLE",
}

func CodeForStatus(status int) string {
	if c, ok := statusCodes[status]; ok {
		return c
	}
	return fmt.Sprintf("HTTP_%d", status)
}

// Error is the JSON error envelope the web client understands.
type Error struct {
	Status             int      `json:"-"`
	Message            string   `json:"message"`
	Code               string   `json:"code"`
	Issues             []Issue  `json:"issues,omitempty"`
	MissingPermissions []string `json:"missingPermissions,omitempty"`
}

type Issue struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

func NewError(status int, message string) *Error {
	return &Error{Status: status, Message: message, Code: CodeForStatus(status)}
}

func BadRequest(msg string) *Error   { return NewError(400, msg) }
func Unauthorized(msg string) *Error { return NewError(401, msg) }
func Forbidden(msg string) *Error    { return NewError(403, msg) }
func NotFound(msg string) *Error     { return NewError(404, msg) }
func Conflict(msg string) *Error     { return NewError(409, msg) }
func Internal(msg string) *Error     { return NewError(500, msg) }

func (e *Error) WithCode(code string) *Error {
	e.Code = code
	return e
}

func (e *Error) WithIssues(issues ...Issue) *Error {
	e.Issues = issues
	e.Code = "VALIDATION_ERROR"
	return e
}

func (e *Error) WithMissing(perms ...string) *Error {
	e.MissingPermissions = perms
	e.Code = "MISSING_PERMISSION"
	return e
}

func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func WriteError(w http.ResponseWriter, err error) {
	var he *Error
	if errors.As(err, &he) {
		WriteJSON(w, he.Status, he)
		return
	}
	WriteJSON(w, 500, NewError(500, "Internal server error"))
}

func ReadJSON(r *http.Request, v any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		return BadRequest("Could not read request body")
	}
	if len(body) > MaxBody {
		return NewError(413, "Request body too large")
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil
	}
	if err := json.Unmarshal(body, v); err != nil {
		return BadRequest("Request body must be valid JSON")
	}
	return nil
}

func ReadBody(r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		return nil, BadRequest("Could not read request body")
	}
	if len(body) > MaxBody {
		return nil, NewError(413, "Request body too large")
	}
	return body, nil
}

const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// NewID produces a cuid2-shaped identifier (letter first, 24 chars total).
func NewID() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand never fails in practice; fall back to time based value.
		return fmt.Sprintf("c%023d", time.Now().UnixNano()%1000000000000000000)
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	if b[0] >= '0' && b[0] <= '9' {
		b[0] = 'a'
	}
	return string(b)
}

func NewToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return strings.TrimRight(strings.ReplaceAll(fmt.Sprintf("%x", b), "-", ""), "\n")
}

// ISO renders a timestamp the way the TypeScript API does (millisecond UTC).
const isoLayout = "2006-01-02T15:04:05.000Z"

func FormatTime(t time.Time) string { return t.UTC().Format(isoLayout) }

func FormatTimePtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := FormatTime(*t)
	return &s
}

// ParseTime accepts the formats the web client sends (ISO with or without
// milliseconds, sometimes a plain date).
func ParseTime(s string) (*time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000Z07:00",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			t = t.UTC()
			return &t, nil
		}
	}
	return nil, fmt.Errorf("invalid date: %s", s)
}

func Ptr[T any](v T) *T { return &v }

func Int(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case string:
		i, _ := strconv.Atoi(n)
		return i
	}
	return 0
}

// QueryInt reads an integer query parameter with bounds.
func QueryInt(r *http.Request, key string, def, min, max int) int {
	raw := r.URL.Query().Get(key)
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if n < min {
		n = min
	}
	if n > max {
		n = max
	}
	return n
}

func QueryBool(r *http.Request, key string) bool {
	v := strings.ToLower(r.URL.Query().Get(key))
	return v == "true" || v == "1"
}

// TruncateRunes keeps at most n characters.
func TruncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
