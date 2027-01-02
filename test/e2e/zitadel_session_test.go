//go:build e2e

package e2e

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	zitadelMissingUser = `{"code":5,"message":"User could not be found (QUERY-Dfbg2)","details":[]}`
	zitadelSessionOK   = `{"sessionId":"session-id","sessionToken":"session-token","details":{}}`
)

func TestZitadelSessionEventualSuccess(t *testing.T) {
	var requests atomic.Int32
	const wantBody = `{"checks":{"idpIntent":{"idpIntentId":"intent-id","idpIntentToken":"intent-token"},"user":{"userId":"user-id"}}}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := requests.Add(1)
		if r.Method != http.MethodPost || r.URL.RequestURI() != "/v2/sessions" {
			t.Errorf("request = %s %s, want POST /v2/sessions", r.Method, r.URL.RequestURI())
		}
		for key, want := range map[string]string{
			"Content-Type": "application/json", "Accept": "application/json",
			"Authorization": "Bearer fixture-token", "X-Zitadel-Orgid": "fixture-org",
		} {
			if got := r.Header.Get(key); got != want {
				t.Errorf("request %d: %s = %q, want %q", n, key, got, want)
			}
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != wantBody {
			t.Errorf("request %d: body = %s, error = %v, want %s", n, body, err, wantBody)
		}
		w.Header().Set("Content-Type", "application/json")
		if n <= 2 {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, zitadelMissingUser)
			return
		}
		w.WriteHeader(http.StatusCreated)
		fmt.Fprint(w, zitadelSessionOK)
	}))
	defer server.Close()
	api := &jsonAPI{base: server.URL, auth: "Bearer original-token", extra: map[string]string{
		"Authorization": "Bearer fixture-token", "X-Zitadel-Orgid": "fixture-org",
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	session, err := api.createZitadelSession(ctx, "intent-id", "intent-token", "user-id")
	if err != nil {
		t.Fatal(err)
	}
	if session.SessionID != "session-id" || session.SessionToken != "session-token" {
		t.Fatalf("session = %+v, want the decoded session ID and token", session)
	}
	if got := requests.Load(); got != 3 {
		t.Fatalf("requests = %d, want 3", got)
	}
}

func TestZitadelSessionNonRetryable(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		body     string
		wantErr  string
		afterLag bool
	}{
		{"unauthorized", 401, zitadelMissingUser, "HTTP 401", false},
		{"forbidden", 403, zitadelMissingUser, "HTTP 403", false},
		{"server_error", 500, zitadelMissingUser, "HTTP 500", false},
		{"unknown_user_error", 404, `{"code":5,"message":"User could not be found (QUERY-other)"}`, "QUERY-other", false},
		{"wrong_code", 404, `{"code":7,"message":"Permission denied (QUERY-Dfbg2)"}`, "HTTP 404", false},
		{"missing_code", 404, `{"message":"User could not be found (QUERY-Dfbg2)"}`, "HTTP 404", false},
		{"marker_in_details", 404, `{"code":5,"message":"Other failure","details":["QUERY-Dfbg2"]}`, "Other failure", false},
		{"plain_text_error", 404, "User could not be found (QUERY-Dfbg2)", "HTTP 404", false},
		{"malformed_error", 404, zitadelMissingUser[:len(zitadelMissingUser)-1], "HTTP 404", false},
		{"redirect", 307, zitadelMissingUser, "HTTP 307", false},
		{"malformed_success", 200, "{", "decode", false},
		{"trailing_json", 200, zitadelSessionOK + `{}`, "decode", false},
		{"empty_success", 200, "", "decode", false},
		{"no_content", 204, "", "decode", false},
		{"null_success", 200, "null", "missing sessionId or sessionToken", false},
		{"missing_id", 200, `{"sessionToken":"token"}`, "missing sessionId or sessionToken", false},
		{"missing_token", 200, `{"sessionId":"id"}`, "missing sessionId or sessionToken", false},
		{"wrong_field_type", 200, `{"sessionId":7,"sessionToken":"token"}`, "decode", false},
		{"unauthorized_after_lag", 401, `{"code":16,"message":"Unauthenticated"}`, "Unauthenticated", true},
		{"malformed_success_after_lag", 200, "{", "decode", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := requests.Add(1)
				if tc.afterLag && n == 1 {
					w.WriteHeader(http.StatusNotFound)
					fmt.Fprint(w, zitadelMissingUser)
					return
				}
				w.Header().Set("Location", "/unexpected-redirect")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()
			api := &jsonAPI{base: server.URL}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			session, err := api.createZitadelSession(ctx, "intent-id", "intent-token", "user-id")
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "POST /v2/sessions") {
				t.Fatalf("error = %v, want POST /v2/sessions and %q", err, tc.wantErr)
			}
			if session != (zitadelSession{}) {
				t.Fatalf("error returned a session: %+v", session)
			}
			want := int32(1)
			if tc.afterLag {
				want++
			}
			if got := requests.Load(); got != want {
				t.Fatalf("requests = %d, want %d", got, want)
			}
		})
	}
}

func TestZitadelSessionBoundedExhaustion(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, zitadelMissingUser)
	}))
	defer server.Close()
	api := &jsonAPI{base: server.URL}
	const budget = 250 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), budget)
	defer cancel()
	start := time.Now()
	_, err := api.createZitadelSession(ctx, "intent-id", "intent-token", "user-id")
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "HTTP 404") || !strings.Contains(err.Error(), "QUERY-Dfbg2") {
		t.Fatalf("error = %v, want deadline and last missing-user response", err)
	}
	if elapsed < budget/2 || elapsed > budget+500*time.Millisecond {
		t.Fatalf("elapsed = %s, want %s with at most 500ms scheduling allowance", elapsed, budget)
	}
	if got := requests.Load(); got < 2 || got > 3 {
		t.Fatalf("requests = %d, want 2 or 3 within the total budget", got)
	}
}

func TestZitadelSessionDeadlineIncludesHTTP(t *testing.T) {
	for _, phase := range []string{"headers", "body", "request_after_lag"} {
		t.Run(phase, func(t *testing.T) {
			var requests atomic.Int32
			release := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Reading the request lets net/http observe client cancellation.
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error(err)
					return
				}
				n := requests.Add(1)
				if phase == "request_after_lag" && n == 1 {
					w.WriteHeader(http.StatusNotFound)
					fmt.Fprint(w, zitadelMissingUser)
					return
				}
				if phase == "body" {
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `{"sessionId":`)
					w.(http.Flusher).Flush()
				}
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}))
			defer server.Close()
			defer close(release)
			api := &jsonAPI{base: server.URL}
			const budget = 250 * time.Millisecond
			ctx, cancel := context.WithTimeout(t.Context(), budget)
			defer cancel()
			start := time.Now()
			_, err := api.createZitadelSession(ctx, "intent-id", "intent-token", "user-id")
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("error = %v, want deadline exceeded", err)
			}
			if elapsed := time.Since(start); elapsed > budget+500*time.Millisecond {
				t.Fatalf("HTTP %s exceeded total budget: %s", phase, elapsed)
			}
			want := int32(1)
			if phase == "request_after_lag" {
				want++
				if !strings.Contains(err.Error(), "QUERY-Dfbg2") {
					t.Fatalf("lost previous response on deadline: %v", err)
				}
			}
			if got := requests.Load(); got != want {
				t.Fatalf("requests = %d, want %d", got, want)
			}
		})
	}
}

func TestZitadelSessionTransportFailure(t *testing.T) {
	for _, truncatedBody := range []bool{false, true} {
		t.Run(fmt.Sprintf("truncated_body_%t", truncatedBody), func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if truncatedBody {
					w.Header().Set("Content-Length", "1000")
					w.WriteHeader(http.StatusNotFound)
					fmt.Fprint(w, zitadelMissingUser)
					return
				}
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				conn.Close()
			}))
			defer server.Close()
			api := &jsonAPI{base: server.URL}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			_, err := api.createZitadelSession(ctx, "intent-id", "intent-token", "user-id")
			wantErr := io.EOF
			if truncatedBody {
				wantErr = io.ErrUnexpectedEOF
			}
			if !errors.Is(err, wantErr) {
				t.Fatalf("error = %v, want %v", err, wantErr)
			}
			if got := requests.Load(); got != 1 {
				t.Fatalf("requests = %d, want 1", got)
			}
		})
	}
}

func TestZitadelSessionCanceledBeforeRequest(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, zitadelSessionOK)
	}))
	defer server.Close()
	api := &jsonAPI{base: server.URL}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := api.createZitadelSession(ctx, "intent-id", "intent-token", "user-id")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want canceled", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("requests = %d, want 0", got)
	}
}
