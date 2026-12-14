package api

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/neurorune/kaneo/internal/config"
	"github.com/neurorune/kaneo/internal/store"
)

func TestDumpRoutes(t *testing.T) {
	s := New(&config.Config{}, &store.DB{}, nil)
	_ = chi.Walk(s.Router().(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		fmt.Printf("%s %s\n", method, route)
		return nil
	})
}
