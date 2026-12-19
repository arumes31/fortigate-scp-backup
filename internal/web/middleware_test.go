package web

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAccessLogRedactsTopologySharePath(t *testing.T) {
	const token = "synthetic-bearer-not-a-secret"
	for _, tc := range []struct {
		name, requestPath, want string
	}{
		{"page", "/topology/shared/" + token, "/topology/shared/[redacted]"},
		{"data", "/topology/shared/" + token + "/data", "/topology/shared/[redacted]"},
		{"devices", "/topology/shared/" + token + "/devices", "/topology/shared/[redacted]"},
		{"unknown route", "/topology/shared/" + token + "/missing", "/topology/shared/[redacted]"},
		{"plain route", "/topology/data/1", "/topology/data/1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			srv := &Server{logger: slog.New(slog.NewTextHandler(&logs, nil))}
			h := srv.accessLog(http.HandlerFunc(http.NotFound))
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, tc.requestPath, nil))
			if got := logs.String(); strings.Contains(got, token) || !strings.Contains(got, tc.want) {
				t.Fatalf("wrong access log path: %s", got)
			}
		})
	}
}
