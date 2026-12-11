package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/RabbITCybErSeC/IMTREX/server/api"
)

// serveAPI dispatches a request through the dedicated server/api handlers on
// the production path-decoding engine, minus auth, so tests exercise real
// route parameters.
func serveAPI(s *Server, method, target, body string) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	return serveAPIRequest(s, httptest.NewRequest(method, target, reader))
}

func serveAPIRequest(s *Server, req *http.Request) *httptest.ResponseRecorder {
	engine := api.NewEngine()
	s.registerAPIHandlers(engine)
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)
	return rec
}
