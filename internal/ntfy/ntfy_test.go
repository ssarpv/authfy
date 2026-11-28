// SPDX-FileCopyrightText: 2026 sarp
// SPDX-License-Identifier: GPL-3.0-or-later

package ntfy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ssarpv/authfy/internal/config"
)

func TestBuildTopicURL(t *testing.T) {
	tests := []struct {
		name     string
		cfg      config.Config
		topic    string
		expected string
	}{
		{
			name:     "url without trailing slash",
			cfg:      config.Config{NtfyURL: "https://ntfy.example.com"},
			topic:    "test",
			expected: "https://ntfy.example.com/test",
		},
		{
			name:     "url with trailing slash",
			cfg:      config.Config{NtfyURL: "https://ntfy.example.com/"},
			topic:    "test",
			expected: "https://ntfy.example.com/test",
		},
		{
			name:     "empty topic for root publish",
			cfg:      config.Config{NtfyURL: "https://ntfy.example.com"},
			topic:    "",
			expected: "https://ntfy.example.com/",
		},
		{
			name:     "topic with leading slash",
			cfg:      config.Config{NtfyURL: "https://ntfy.example.com/"},
			topic:    "/test",
			expected: "https://ntfy.example.com/test",
		},
	}

	for _, con := range tests {
		t.Run(con.name, func(t *testing.T) {
			client := NewClient(&con.cfg)
			got := client.BuildTopicURL(con.topic)
			if got != con.expected {
				t.Errorf("BuildTopicURL(%q) = %v; want %v", con.topic, got, con.expected)
			}
		})
	}
}

func TestActionHeaders(t *testing.T) {
	tests := []struct {
		name     string
		cfg      config.Config
		expected string
	}{
		{
			name:     "bearer token",
			cfg:      config.Config{NtfyToken: "tk_test_token"},
			expected: "Bearer tk_test_token",
		},
		{
			name:     "basic auth",
			cfg:      config.Config{NtfyUsername: "alice", NtfyPassword: "test_password"},
			expected: "Basic YWxpY2U6dGVzdF9wYXNzd29yZA==",
		},
		{
			name:     "no credentials",
			cfg:      config.Config{},
			expected: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := NewClient(&tc.cfg)
			headers := client.ActionHeaders()
			if tc.expected == "" {
				if headers != nil {
					t.Errorf("expected nil headers, got %v", headers)
				}
				return
			}
			if got := headers["Authorization"]; got != tc.expected {
				t.Errorf("ActionHeaders()[Authorization] = %q; want %q", got, tc.expected)
			}
		})
	}
}

func TestSend(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}

		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("expected Content-Type application/json, got %s", r.Header.Get("Content-Type"))
		}

		if r.Header.Get("Authorization") != "Bearer tk_test_token" {
			t.Errorf("unexpected auth header: %s", r.Header.Get("Authorization"))
		}

		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("failed to read body: %v", err)
		}

		var rawPayload map[string]any
		if err := json.Unmarshal(rawBody, &rawPayload); err != nil {
			t.Errorf("failed to decode raw body: %v", err)
		}
		if got, ok := rawPayload["priority"]; !ok || got != float64(4) {
			t.Errorf("expected lowercase JSON key priority=4, got %v (present=%v)", got, ok)
		}

		var received Notification
		if err := json.Unmarshal(rawBody, &received); err != nil {
			t.Errorf("failed to decode body: %v", err)
		}

		if received.Topic != "alice-ssh-2fa" {
			t.Errorf("expected topic alice-ssh-2fa, got %s", received.Topic)
		}

		if received.Message != "Testing" {
			t.Errorf("expected message Testing, got %s", received.Message)
		}
		if received.Priority != 4 {
			t.Errorf("expected priority 4, got %d", received.Priority)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewClient(&config.Config{
		NtfyURL:       server.URL,
		NtfyToken:     "tk_test_token",
		NtfyTopicBase: "alice-",
		AuthTimeout:   5,
	})

	err := client.Send(context.Background(), Notification{
		Topic:    "alice-ssh-2fa",
		Message:  "Testing",
		Priority: 4,
	})
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
}

func TestUpdate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}

		if r.Header.Get("Authorization") != "Bearer tk_test_token" {
			t.Errorf("unexpected auth header: %s", r.Header.Get("Authorization"))
		}
		if r.Header.Get("X-Sequence-ID") != "testing_sequence" {
			t.Errorf("unexpected sequence id header: %s", r.Header.Get("X-Sequence-ID"))
		}
		if r.Header.Get("X-Title") != "updated_title" {
			t.Errorf("unexpected title header: %s", r.Header.Get("X-Title"))
		}

		if r.URL.Path != "/alice-ssh-test" {
			t.Errorf("expected request path /alice-ssh-test, got: %s", r.URL.Path)
		}

		defer r.Body.Close()

		bodyBytes, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("failed to read body: %v", err)
		}

		if string(bodyBytes) != "updated_message" {
			t.Errorf("expected message updated_message, got %s", string(bodyBytes))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewClient(&config.Config{
		NtfyURL:       server.URL,
		NtfyToken:     "tk_test_token",
		NtfyTopicBase: "alice-",
		AuthTimeout:   5,
	})

	err := client.Update(context.Background(), "ssh-test", "testing_sequence", Notification{Message: "updated_message", Title: "updated_title"})
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
}

func TestSubscribeAndWait_Stream(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/alice-ssh-test/json" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.URL.RawQuery != "" {
			t.Errorf("expected no query parameters, got: %s", r.URL.RawQuery)
		}

		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("expected ResponseWriter to implement http.Flusher")
		}

		w.WriteHeader(http.StatusOK)

		fmt.Fprintln(w, `{"event":"open"}`)
		flusher.Flush()

		fmt.Fprintln(w, `{"event":"keepalive"}`)
		flusher.Flush()

		fmt.Fprintln(w, ``)
		flusher.Flush()
		fmt.Fprintln(w, `{"event":"kee`)
		flusher.Flush()

		fmt.Fprintln(w, `{"event":"message","message":"ACCEPT"}`)
		flusher.Flush()
	}))
	defer server.Close()

	client := NewClient(&config.Config{
		NtfyURL:       server.URL,
		NtfyToken:     "tk_test_token",
		NtfyTopicBase: "alice-",
		AuthTimeout:   5,
	})

	sub, err := client.Subscribe(context.Background(), "ssh-test")
	if err != nil {
		t.Fatalf("expected no error on subscribe, got: %v", err)
	}
	defer sub.Close()

	msg, err := sub.Wait()
	if err != nil {
		t.Fatalf("expected no error on wait, got: %v", err)
	}
	if msg != "ACCEPT" {
		t.Fatalf("expected ACCEPT, got: %s", msg)
	}
}

func TestSubscribeAndWait_Timeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/alice-ssh-test/json" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.URL.RawQuery != "" {
			t.Errorf("expected no query parameters, got: %s", r.URL.RawQuery)
		}

		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("expected ResponseWriter to implement http.Flusher")
		}

		w.WriteHeader(http.StatusOK)

		fmt.Fprintln(w, `{"event":"open"}`)
		flusher.Flush()

		<-r.Context().Done()
	}))
	defer server.Close()

	client := NewClient(&config.Config{
		NtfyURL:       server.URL,
		NtfyToken:     "tk_test_token",
		NtfyTopicBase: "alice-",
		AuthTimeout:   5,
	})
	client.Timeout = 100 * time.Millisecond

	sub, err := client.Subscribe(context.Background(), "ssh-test")
	if err != nil {
		t.Fatalf("expected no error on subscribe, got: %v", err)
	}
	defer sub.Close()

	msg, err := sub.Wait()
	if err != nil {
		t.Fatalf("expected nil error on timeout, got: %v", err)
	}
	if msg != "" {
		t.Fatalf("expected empty message on timeout, got: %q", msg)
	}
}

func TestSubscribe_ClosedBeforeOpen(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewClient(&config.Config{
		NtfyURL:       server.URL,
		NtfyToken:     "tk_test_token",
		NtfyTopicBase: "alice-",
		AuthTimeout:   5,
	})

	sub, err := client.Subscribe(context.Background(), "ssh-test")
	if err == nil {
		sub.Close()
		t.Fatal("expected error when stream closes before open event, got nil")
	}
}

func TestNon200Responses(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, "invalid token")
	}))
	defer server.Close()

	client := NewClient(&config.Config{
		NtfyURL:       server.URL,
		NtfyToken:     "tk_test_token",
		NtfyTopicBase: "alice-",
		AuthTimeout:   5,
	})

	t.Run("Send non-200", func(t *testing.T) {
		err := client.Send(context.Background(), Notification{Topic: "alice-ssh", Message: "test"})
		if err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "invalid token") {
			t.Errorf("expected 401 error with body, got: %v", err)
		}
	})

	t.Run("Update non-200", func(t *testing.T) {
		err := client.Update(context.Background(), "ssh", "testing_sequence", Notification{Message: "test"})
		if err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "invalid token") {
			t.Errorf("expected 401 error with body, got: %v", err)
		}
	})

	t.Run("Subscribe non-200", func(t *testing.T) {
		sub, err := client.Subscribe(context.Background(), "ssh")
		if err == nil {
			sub.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "invalid token") {
			t.Errorf("expected 401 error with body, got: %v", err)
		}
	})
}

func TestAddAuthorization(t *testing.T) {
	tests := []struct {
		name     string
		cfg      config.Config
		expected string
	}{
		{
			name:     "bearer token only",
			cfg:      config.Config{NtfyToken: "tk_test_token"},
			expected: "Bearer tk_test_token",
		},
		{
			name:     "basic auth only",
			cfg:      config.Config{NtfyUsername: "alice", NtfyPassword: "test_password"},
			expected: "Basic YWxpY2U6dGVzdF9wYXNzd29yZA==",
		},
		{
			name:     "no credentials",
			cfg:      config.Config{},
			expected: "",
		},
	}

	for _, con := range tests {
		t.Run(con.name, func(t *testing.T) {
			client := NewClient(&con.cfg)
			req, err := http.NewRequest(http.MethodGet, "https://ntfy.example.com", nil)
			if err != nil {
				t.Fatalf("failed to create request: %v", err)
			}

			client.AddAuthorization(req)
			got := req.Header.Get("Authorization")
			if got != con.expected {
				t.Errorf("Authorization header = %q; want %q", got, con.expected)
			}
		})
	}
}
