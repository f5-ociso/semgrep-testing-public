package main

// Intentionally vulnerable Go test program for validating Semgrep Code (SAST),
// Supply Chain (SCA), and Secrets scanners on an external fork PR.
// All credentials below are synthetic dummy test values. Do NOT deploy.

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"

	"golang.org/x/net/html"
)

// SECRETS: Synthetic hardcoded credentials (NO_VALIDATOR rules, non-production dummy values)
const (
	testPostgresURI = "postgres://dbadmin:S3cr3tP4ssw0rdT3st9988@db.example.com:5432/appdb?sslmode=disable"
	testDummyJWT    = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QgVXNlciIsImFkbWluIjp0cnVlfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	testAPIKey      = "api_secret_9f8e7d6c5b4a3928172635445566778899aabbcc"
)

func vulnerableHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := r.URL.Query().Get("user")
		cmd := r.URL.Query().Get("cmd")

		// SAST: SQL injection via string formatting
		query := fmt.Sprintf("SELECT id, email FROM users WHERE username = '%s'", user)
		_, _ = db.Query(query)

		// SAST: OS command injection via untrusted query parameter
		out, _ := exec.Command("sh", "-c", cmd).Output()

		// SAST: Weak hash algorithm (MD5)
		sum := md5.Sum(out)

		// SCA: Reachable call into vulnerable golang.org/x/net v0.17.0
		_, _ = html.Parse(r.Body)

		_, _ = fmt.Fprintf(w, "%x %s %s %s", sum, testPostgresURI, testDummyJWT, testAPIKey)
	}
}

func main() {
	// SAST: Insecure TLS configuration
	_ = &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	http.HandleFunc("/test", vulnerableHandler(nil))
	_ = http.ListenAndServe(":8080", nil)
}
