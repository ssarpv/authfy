// SPDX-FileCopyrightText: 2026 sarp
// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoad_ValidFile(t *testing.T) {
	tempDir := t.TempDir()
	cfgPath := filepath.Join(tempDir, "authfy_config.json")

	rawJSON := `{
		"ntfy_base_url":"https://ntfy.example.com",
		"ntfy_token":"tk_test_token",
		"ntfy_username":"alice",
		"ntfy_password":"test_password",
		"ntfy_base_topic":"alice-",
		"ntfy_request_topic":"ssh-2fa",
		"auth_timeout":30,
		"log_path":"/tmp/authfy.log",
		"whitelisted_ips":["127.0.0.1", "192.168.1.0/24"]
	}`

	if err := os.WriteFile(cfgPath, []byte(rawJSON), 0o600); err != nil {
		t.Fatalf("failed to write temp config: %v", err)
	}

	cfg, err := Load(cfgPath, "")
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}

	if cfg.NtfyURL != "https://ntfy.example.com" {
		t.Errorf("expected NtfyURL to be https://ntfy.example.com, got %s", cfg.NtfyURL)
	}
	if cfg.NtfyToken != "tk_test_token" {
		t.Errorf("expected NtfyToken to be tk_test_token, got %s", cfg.NtfyToken)
	}
	if cfg.NtfyUsername != "alice" {
		t.Errorf("expected NtfyUsername to be alice, got %s", cfg.NtfyUsername)
	}
	if cfg.NtfyPassword != "test_password" {
		t.Errorf("expected NtfyPassword to be test_password, got %s", cfg.NtfyPassword)
	}
	if cfg.NtfyTopicBase != "alice-" {
		t.Errorf("expected NtfyTopicBase to be alice-, got %s", cfg.NtfyTopicBase)
	}
	if cfg.NtfyRequestTopic != "ssh-2fa" {
		t.Errorf("expected NtfyRequestTopic to be ssh-2fa, got %s", cfg.NtfyRequestTopic)
	}
	if cfg.AuthTimeout != 30 {
		t.Errorf("expected AuthTimeout to be 30, got %d", cfg.AuthTimeout)
	}
	if cfg.LogPath != "/tmp/authfy.log" {
		t.Errorf("expected LogPath to be /tmp/authfy.log, got %s", cfg.LogPath)
	}
	if cfg.Timeout() != 30*time.Second {
		t.Errorf("expected Timeout() to be 30s, got %v", cfg.Timeout())
	}
	if cfg.NotificationPriority != 3 {
		t.Errorf("expected default NotificationPriority to be 3, got %d", cfg.NotificationPriority)
	}
	if !cfg.Syslog {
		t.Errorf("expected default Syslog to be true, got false")
	}
}

func TestLoad_SyslogOption(t *testing.T) {
	tests := []struct {
		name    string
		rawJSON string
		want    bool
	}{
		{
			name:    "omitted defaults to true",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa"}`,
			want:    true,
		},
		{
			name:    "explicitly enabled",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","syslog":true}`,
			want:    true,
		},
		{
			name:    "explicitly disabled",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","syslog":false}`,
			want:    false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "authfy_config.json")
			if err := os.WriteFile(cfgPath, []byte(tc.rawJSON), 0o600); err != nil {
				t.Fatalf("failed to write temp config: %v", err)
			}

			cfg, err := Load(cfgPath, "")
			if err != nil {
				t.Fatalf("expected no error, got: %v", err)
			}
			if cfg.Syslog != tc.want {
				t.Errorf("cfg.Syslog = %v; want %v", cfg.Syslog, tc.want)
			}
		})
	}
}

func TestLoad_MissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missingFile.json"), "")
	if err == nil {
		t.Fatal("expected error for missing config, got nil")
	}
}

func TestLoad_MalformedJSON(t *testing.T) {
	tempDir := t.TempDir()
	cfgPath := filepath.Join(tempDir, "bad_config.json")

	if err := os.WriteFile(cfgPath, []byte(`{"ntfy_base_url": }`), 0o600); err != nil {
		t.Fatalf("failed to write malformed config: %v", err)
	}

	_, err := Load(cfgPath, "")
	if err == nil {
		t.Fatal("expected JSON decoding error, got nil")
	}
}

func TestLoad_Permissions(t *testing.T) {
	tests := []struct {
		name    string
		perm    os.FileMode
		wantErr bool
	}{
		{name: "owner read-write (0600)", perm: 0o600, wantErr: false},
		{name: "owner read-only (0400)", perm: 0o400, wantErr: false},
		{name: "group readable (0640)", perm: 0o640, wantErr: true},
		{name: "world readable (0644)", perm: 0o644, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "authfy_config.json")
			if err := os.WriteFile(cfgPath, []byte(`{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa"}`), 0o600); err != nil {
				t.Fatalf("failed to write temp config: %v", err)
			}
			if err := os.Chmod(cfgPath, tc.perm); err != nil {
				t.Fatalf("failed to chmod temp config: %v", err)
			}

			_, err := Load(cfgPath, "")
			if tc.wantErr && err == nil {
				t.Errorf("expected error for permissions %04o, got nil", tc.perm)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("expected no error for permissions %04o, got: %v", tc.perm, err)
			}
		})
	}
}

func TestLoad_Validation(t *testing.T) {
	tests := []struct {
		name    string
		rawJSON string
		wantErr bool
	}{
		{
			name:    "valid minimal config uses default timeout",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa"}`,
			wantErr: false,
		},
		{
			name:    "missing ntfy_base_url",
			rawJSON: `{"ntfy_request_topic":"ssh-2fa"}`,
			wantErr: true,
		},
		{
			name:    "invalid ntfy_base_url scheme",
			rawJSON: `{"ntfy_base_url":"ftp://ntfy.example.com","ntfy_request_topic":"ssh-2fa"}`,
			wantErr: true,
		},
		{
			name:    "missing ntfy_request_topic",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com"}`,
			wantErr: true,
		},
		{
			name:    "zero auth_timeout",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","auth_timeout":0}`,
			wantErr: true,
		},
		{
			name:    "negative auth_timeout",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","auth_timeout":-5}`,
			wantErr: true,
		},
		{
			name:    "invalid whitelisted_ips entry",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","whitelisted_ips":["not-an-ip"]}`,
			wantErr: true,
		},
		{
			name:    "user entry missing pam_user",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","users":[{"ntfy_token":"tk_bob"}]}`,
			wantErr: true,
		},
		{
			name:    "duplicate pam_user entries",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","users":[{"pam_user":"bob","ntfy_token":"tk_1"},{"pam_user":"bob","ntfy_token":"tk_2"}]}`,
			wantErr: true,
		},
		{
			name:    "user entry whitespace-only ntfy_request_topic",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","users":[{"pam_user":"bob","ntfy_request_topic":"   "}]}`,
			wantErr: true,
		},
		{
			name:    "valid notification_priority min (1)",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","notification_priority":1}`,
			wantErr: false,
		},
		{
			name:    "valid notification_priority max (5)",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","notification_priority":5}`,
			wantErr: false,
		},
		{
			name:    "zero notification_priority",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","notification_priority":0}`,
			wantErr: true,
		},
		{
			name:    "negative notification_priority",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","notification_priority":-1}`,
			wantErr: true,
		},
		{
			name:    "too high notification_priority",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","notification_priority":6}`,
			wantErr: true,
		},
		{
			name:    "user entry explicit zero notification_priority",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","users":[{"pam_user":"bob","notification_priority":0}]}`,
			wantErr: true,
		},
		{
			name:    "user entry out-of-range notification_priority",
			rawJSON: `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","users":[{"pam_user":"bob","notification_priority":6}]}`,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "authfy_config.json")
			if err := os.WriteFile(cfgPath, []byte(tc.rawJSON), 0o600); err != nil {
				t.Fatalf("failed to write temp config: %v", err)
			}

			cfg, err := Load(cfgPath, "")
			if tc.wantErr && err == nil {
				t.Fatalf("expected validation error, got nil")
			}
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("expected no error, got: %v", err)
				}
				if cfg.AuthTimeout != 30 {
					t.Errorf("expected default AuthTimeout 30, got %d", cfg.AuthTimeout)
				}
			}
		})
	}
}

func TestLoad_PerUserOverrides(t *testing.T) {
	rawJSON := `{
		"ntfy_base_url": "https://ntfy.example.com",
		"ntfy_token": "tk_global",
		"ntfy_username": "global_user",
		"ntfy_password": "global_password",
		"ntfy_base_topic": "global-",
		"ntfy_request_topic": "ssh-2fa",
		"notification_priority": 4,
		"users": [
			{
				"pam_user": "alice",
				"ntfy_token": "tk_alice",
				"ntfy_base_topic": "alice-",
				"ntfy_request_topic": "alice-2fa",
				"notification_priority": 5
			},
			{
				"pam_user": "bob",
				"ntfy_username": "bob_user",
				"ntfy_password": "bob_password"
			},
			{
				"pam_user": "carol",
				"ntfy_request_topic": "carol-2fa"
			}
		]
	}`

	cfgPath := filepath.Join(t.TempDir(), "authfy_config.json")
	if err := os.WriteFile(cfgPath, []byte(rawJSON), 0o600); err != nil {
		t.Fatalf("failed to write temp config: %v", err)
	}

	t.Run("matching user with token overrides token and topics and clears basic auth", func(t *testing.T) {
		cfg, err := Load(cfgPath, "alice")
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if cfg.NtfyToken != "tk_alice" {
			t.Errorf("expected NtfyToken tk_alice, got %q", cfg.NtfyToken)
		}
		if cfg.NtfyUsername != "" || cfg.NtfyPassword != "" {
			t.Errorf("expected basic auth cleared, got user=%q pass=%q", cfg.NtfyUsername, cfg.NtfyPassword)
		}
		if cfg.NtfyTopicBase != "alice-" {
			t.Errorf("expected NtfyTopicBase alice-, got %q", cfg.NtfyTopicBase)
		}
		if cfg.NtfyRequestTopic != "alice-2fa" {
			t.Errorf("expected NtfyRequestTopic alice-2fa, got %q", cfg.NtfyRequestTopic)
		}
		if cfg.NotificationPriority != 5 {
			t.Errorf("expected NotificationPriority 5, got %d", cfg.NotificationPriority)
		}
	})

	t.Run("matching user with basic auth clears global token and inherits topics", func(t *testing.T) {
		cfg, err := Load(cfgPath, "bob")
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if cfg.NtfyToken != "" {
			t.Errorf("expected NtfyToken cleared, got %q", cfg.NtfyToken)
		}
		if cfg.NtfyUsername != "bob_user" || cfg.NtfyPassword != "bob_password" {
			t.Errorf("expected bob basic auth, got user=%q pass=%q", cfg.NtfyUsername, cfg.NtfyPassword)
		}
		if cfg.NtfyTopicBase != "global-" || cfg.NtfyRequestTopic != "ssh-2fa" {
			t.Errorf("expected global topics inherited, got base=%q req=%q", cfg.NtfyTopicBase, cfg.NtfyRequestTopic)
		}
		if cfg.NotificationPriority != 4 {
			t.Errorf("expected global NotificationPriority 4 inherited, got %d", cfg.NotificationPriority)
		}
	})

	t.Run("partial override inherits global credentials and topic base", func(t *testing.T) {
		cfg, err := Load(cfgPath, "carol")
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if cfg.NtfyToken != "tk_global" {
			t.Errorf("expected global token inherited, got %q", cfg.NtfyToken)
		}
		if cfg.NtfyTopicBase != "global-" {
			t.Errorf("expected global topic base inherited, got %q", cfg.NtfyTopicBase)
		}
		if cfg.NtfyRequestTopic != "carol-2fa" {
			t.Errorf("expected NtfyRequestTopic carol-2fa, got %q", cfg.NtfyRequestTopic)
		}
	})

	t.Run("unmatched user uses global defaults", func(t *testing.T) {
		cfg, err := Load(cfgPath, "dave")
		if err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
		if cfg.NtfyToken != "tk_global" || cfg.NtfyTopicBase != "global-" || cfg.NtfyRequestTopic != "ssh-2fa" {
			t.Errorf("expected global defaults, got token=%q base=%q req=%q", cfg.NtfyToken, cfg.NtfyTopicBase, cfg.NtfyRequestTopic)
		}
	})
}

func TestIsWhitelisted(t *testing.T) {
	cfg := &Config{
		WhitelistedIPs: []string{
			"127.0.0.1",
			"::1",
			"192.168.1.0/24",
			"fd00::/8",
			" 10.0.0.5",
		},
	}

	tests := []struct {
		name     string
		rhost    string
		expected bool
	}{
		{name: "exact v4 match", rhost: "127.0.0.1", expected: true},
		{name: "exact v6 match", rhost: "::1", expected: true},
		{name: "v4-mapped v6 exact match", rhost: "::ffff:127.0.0.1", expected: true},
		{name: "v4 CIDR match", rhost: "192.168.1.20", expected: true},
		{name: "v4-mapped v6 CIDR match", rhost: "::ffff:192.168.1.20", expected: true},
		{name: "v6 CIDR match", rhost: "fd00::00ff", expected: true},
		{name: "trimmed whitespace match", rhost: "10.0.0.5", expected: true},
		{name: "outside CIDR v4", rhost: "192.168.2.40", expected: false},
		{name: "outside CIDR v6", rhost: "ff00::ffff", expected: false},
		{name: "unlisted public IP", rhost: "1.1.1.1", expected: false},
		{name: "empty string", rhost: "", expected: false},
		{name: "invalid string", rhost: "not-an-ip", expected: false},
	}

	for _, con := range tests {
		t.Run(con.name, func(t *testing.T) {
			got := cfg.IsWhitelisted(con.rhost)
			if got != con.expected {
				t.Errorf("IsWhitelisted(%q) = %v; want %v", con.rhost, got, con.expected)
			}
		})
	}
}

func TestCheckOwnership(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "authfy_config.json")
	if err := os.WriteFile(cfgPath, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("failed to write temp config: %v", err)
	}
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("failed to stat temp config: %v", err)
	}

	uid := uint32(os.Geteuid())
	gid := uint32(os.Getegid())

	tests := []struct {
		name        string
		expectedUID uint32
		expectedGID uint32
		wantErr     bool
	}{
		{name: "matching uid and gid", expectedUID: uid, expectedGID: gid, wantErr: false},
		{name: "mismatched uid only", expectedUID: uid + 1, expectedGID: gid, wantErr: true},
		{name: "mismatched gid only", expectedUID: uid, expectedGID: gid + 1, wantErr: true},
		{name: "mismatched uid and gid", expectedUID: uid + 1, expectedGID: gid + 1, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkOwnership(cfgPath, info, tc.expectedUID, tc.expectedGID)
			if tc.wantErr && err == nil {
				t.Errorf("expected ownership error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("expected no error, got: %v", err)
			}
		})
	}
}
