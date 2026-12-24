package web

import (
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5/middleware"

	"github.com/arumes31/fortigate-scp-backup/internal/netutil"
)

// clientIP returns the best-guess client address, honouring X-Forwarded-For
// only behind a trusted proxy. Delegates to netutil.ClientIP so the login rate
// limiter and session IP pinning resolve the address identically.
func clientIP(r *http.Request, trustProxy bool) string {
	return netutil.ClientIP(r, trustProxy)
}

// securityHeaders sets a single explicit policy for Core, public, and extension
// routes. Scripts and style elements must be same-origin external resources.
// Trusted runtime positioning (notably the topology canvas) still requires
// style attributes, which are isolated in style-src-attr.
func securityHeaders(hsts bool) func(http.Handler) http.Handler {
	const csp = "default-src 'self'; script-src 'self'; script-src-attr 'none'; " +
		"style-src 'self'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; " +
		"img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; " +
		"base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Content-Security-Policy", csp)
			if hsts {
				h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			}
			next.ServeHTTP(w, r)
		})
	}
}

// accessLog logs one line per request with method, path, status, size, latency
// and the request id.
func (s *Server) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		path := r.URL.Path
		// These paths carry reusable bearer tokens. Redact even if routing failed.
		if strings.HasPrefix(path, "/topology/shared/") {
			path = "/topology/shared/[redacted]"
		}
		s.logger.Info("http request",
			"method", r.Method,
			"path", path,
			"status", ww.Status(),
			"bytes", ww.BytesWritten(),
			"dur_ms", time.Since(start).Milliseconds(),
			"reqid", middleware.GetReqID(r.Context()),
			"remote", r.RemoteAddr,
		)
	})
}

// exposeRequestID mirrors the correlation ID into the response so operators
// can copy the exact value shown on an error page from browser tooling too.
func exposeRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", middleware.GetReqID(r.Context()))
		next.ServeHTTP(w, r)
	})
}
