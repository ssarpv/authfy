// SPDX-FileCopyrightText: 2026 sarp
// SPDX-License-Identifier: GPL-3.0-or-later

package auth

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ssarpv/authfy/internal/config"
	"github.com/ssarpv/authfy/internal/ntfy"
)

func TestRequest_NotificationMessage(t *testing.T) {
	tests := []struct {
		name string
		req  Request
		want string
	}{
		{
			name: "with service and hostname",
			req:  Request{PAMService: "sshd", User: "alice", Hostname: "prod-1", RHost: "203.0.113.10"},
			want: "sshd login for alice@prod-1 from IP 203.0.113.10",
		},
		{
			name: "empty service falls back cleanly without leading space",
			req:  Request{User: "alice", Hostname: "prod-1", RHost: "203.0.113.10"},
			want: "Login for alice@prod-1 from IP 203.0.113.10",
		},
		{
			name: "empty hostname falls back to unknown",
			req:  Request{PAMService: "sudo", User: "alice", RHost: "127.0.0.1"},
			want: "sudo login for alice@unknown from IP 127.0.0.1",
		},
		{
			name: "whitespace service and hostname trimmed",
			req:  Request{PAMService: "  sshd  ", User: "alice", Hostname: "  ", RHost: "203.0.113.10"},
			want: "sshd login for alice@unknown from IP 203.0.113.10",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.req.NotificationMessage(); got != tc.want {
				t.Errorf("NotificationMessage() = %q; want %q", got, tc.want)
			}
		})
	}
}

func TestSanitizeLogField(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{name: "normal username", input: "alice", expected: "alice"},
		{name: "empty string", input: "", expected: "-"},
		{name: "spaces and newline injection", input: "alice from 1.2.3.4\n2026-01-01T00:00:00Z EXPLICIT_REJECT: For user root from 9.9.9.9", expected: "alice_from_1.2.3.4_2026-01-01T00:00:00Z_EXPLICIT_REJECT:_For_user_root_from_9.9.9.9"},
		{name: "carriage return and tab", input: "bob\r\tadmin", expected: "bob__admin"},
		{name: "DEL and non-ASCII", input: "user\x7fname\u00e9", expected: "user_name_"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeLogField(tc.input); got != tc.expected {
				t.Errorf("sanitizeLogField(%q) = %q; want %q", tc.input, got, tc.expected)
			}
		})
	}
}

func TestSanitizeRHost(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{name: "ipv4", input: "127.0.0.1", expected: "127.0.0.1"},
		{name: "ipv6", input: "::1", expected: "::1"},
		{name: "ipv4-mapped ipv6", input: "::ffff:192.168.1.10", expected: "192.168.1.10"},
		{name: "malicious non-ip", input: "1.2.3.4\nforged", expected: "1.2.3.4_forged"},
		{name: "empty", input: "", expected: "-"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := sanitizeRHost(tc.input); got != tc.expected {
				t.Errorf("sanitizeRHost(%q) = %q; want %q", tc.input, got, tc.expected)
			}
		})
	}
}

func TestWriteToLog_PreventsInjectionAndSetsPermissions(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "subdir", "authfy.log")
	cfg := &config.Config{LogPath: logPath}
	req := &Request{
		User:       "attacker from 1.2.3.4\n2026-01-01T00:00:00Z EXPLICIT_REJECT: sshd login for root@host from IP 8.8.8.8",
		RHost:      "::ffff:10.0.0.5",
		PAMService: "sshd\nfake",
		Hostname:   "prod 1\r",
	}

	if err := writeToLog(req, cfg, false, "EXPLICIT"); err != nil {
		t.Fatalf("expected no error writing log, got: %v", err)
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read log file: %v", err)
	}

	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 log line, got %d: %q", len(lines), string(data))
	}
	if !strings.HasSuffix(lines[0], " from IP 10.0.0.5") {
		t.Errorf("unexpected log line: %q", lines[0])
	}

	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("failed to stat log file: %v", err)
	}
	if perm := info.Mode().Perm(); perm&0o007 != 0 {
		t.Errorf("expected log file not to be world-accessible, got %04o", perm)
	}
}

func TestWriteToLog_EmptyPathIsNoOp(t *testing.T) {
	req := &Request{User: "alice", RHost: "127.0.0.1"}
	if err := writeToLog(req, &config.Config{LogPath: ""}, true, "WHITELIST"); err != nil {
		t.Fatalf("expected nil error for empty LogPath, got: %v", err)
	}
}

func TestWriteToLog_UnwritablePathReturnsError(t *testing.T) {
	dir := t.TempDir()
	req := &Request{User: "alice", RHost: "127.0.0.1"}
	if err := writeToLog(req, &config.Config{LogPath: dir}, true, "WHITELIST"); err == nil {
		t.Fatal("expected error when LogPath is a directory, got nil")
	}
}

func TestRecordDecisions(t *testing.T) {
	var lastTitle string
	var lastSeqID string
	var lastBody string
	var updateCalls atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		updateCalls.Add(1)
		lastTitle = r.Header.Get("X-Title")
		lastSeqID = r.Header.Get("X-Sequence-ID")
		body, _ := io.ReadAll(r.Body)
		lastBody = string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	logPath := filepath.Join(t.TempDir(), "auth.log")
	cfg := &config.Config{
		NtfyURL:          server.URL,
		NtfyTopicBase:    "alice-",
		NtfyRequestTopic: "ssh-2fa",
		AuthTimeout:      5,
		LogPath:          logPath,
	}
	client := ntfy.NewClient(cfg)
	req := &Request{
		User:       "alice",
		RHost:      "203.0.113.10",
		PAMService: "sshd",
		Hostname:   "prod-1",
		RequestID:  "req-123",
	}

	var errBuf bytes.Buffer
	RecordAccept(context.Background(), client, req, cfg, false, &errBuf)
	if errBuf.Len() != 0 {
		t.Fatalf("unexpected warning output: %s", errBuf.String())
	}
	if lastTitle != "EXPLICIT_ACCEPT" || lastSeqID != "req-123" {
		t.Errorf("unexpected update headers: title=%q seq=%q", lastTitle, lastSeqID)
	}
	wantMsg := "sshd login for alice@prod-1 from IP 203.0.113.10"
	if lastBody != wantMsg {
		t.Errorf("unexpected update message: got %q, want %q", lastBody, wantMsg)
	}

	RecordReject(context.Background(), nil, req, cfg, true, &errBuf)
	if updateCalls.Load() != 1 {
		t.Errorf("expected nil client to skip Update, got %d calls", updateCalls.Load())
	}

	RecordWhitelist(req, cfg, &errBuf)

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("failed to read log file: %v", err)
	}
	content := string(data)
	for _, want := range []string{
		"EXPLICIT_ACCEPT: sshd login for alice@prod-1 from IP 203.0.113.10",
		"IMPLICIT_REJECT: sshd login for alice@prod-1 from IP 203.0.113.10",
		"WHITELIST_ACCEPT: sshd login for alice@prod-1 from IP 203.0.113.10",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("log missing %q:\n%s", want, content)
		}
	}
}
