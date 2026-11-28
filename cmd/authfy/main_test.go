// SPDX-FileCopyrightText: 2026 sarp
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ssarpv/authfy/internal/auth"
	"github.com/ssarpv/authfy/internal/config"
	"github.com/ssarpv/authfy/internal/ntfy"
)

type fakeSyslog struct {
	mu       sync.Mutex
	dials    int
	infos    []string
	warnings []string
	errs     []string
	closed   int
}

func (f *fakeSyslog) Info(m string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.infos = append(f.infos, m)
	return nil
}

func (f *fakeSyslog) Warning(m string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.warnings = append(f.warnings, m)
	return nil
}

func (f *fakeSyslog) Err(m string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errs = append(f.errs, m)
	return nil
}

func (f *fakeSyslog) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed++
	return nil
}

func stubSyslog(t *testing.T) *fakeSyslog {
	t.Helper()
	fake := &fakeSyslog{}
	orig := dialSyslog
	dialSyslog = func() (auth.SyslogWriter, error) {
		fake.mu.Lock()
		fake.dials++
		fake.mu.Unlock()
		return fake, nil
	}
	t.Cleanup(func() {
		dialSyslog = orig
	})
	return fake
}

type notificationToInspect struct {
	Event   string        `json:"event"`
	Message string        `json:"message"`
	Actions []ntfy.Action `json:"actions"`
}

func runApp(t *testing.T, binPath, cfgPath, rhost string) int {
	t.Helper()

	cmd := exec.Command(binPath, "-c", cfgPath)
	cmd.Env = append(os.Environ(),
		"PAM_USER=alice",
		"PAM_RHOST="+rhost,
		"PAM_TYPE=auth",
		"PAM_SERVICE=sshd")

	err := cmd.Run()
	if err == nil {
		return 0
	}

	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return exitErr.ExitCode()
	}

	t.Fatalf("failed to execute binary: %v", err)
	return -1
}

func simulatePhoneAction(ctx context.Context, cfg config.Config, targetLabel string) (<-chan struct{}, <-chan error) {
	ready := make(chan struct{})
	errChan := make(chan error, 1)

	go func() {
		defer close(errChan)
		endpoint := fmt.Sprintf("%s/%s%s/json",
			strings.TrimRight(cfg.NtfyURL, "/"),
			cfg.NtfyTopicBase,
			cfg.NtfyRequestTopic)

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			errChan <- err
			return
		}

		if cfg.NtfyToken != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.NtfyToken)
		}

		res, err := http.DefaultClient.Do(req)
		if err != nil {
			errChan <- err
			return
		}
		defer res.Body.Close()

		if res.StatusCode != http.StatusOK {
			errChan <- fmt.Errorf("unexpected stream status: %d", res.StatusCode)
			return
		}

		scanner := bufio.NewScanner(res.Body)
		isReady := false

		for scanner.Scan() {
			line := scanner.Bytes()
			if len(line) == 0 {
				continue
			}

			var evt notificationToInspect
			if err := json.Unmarshal(line, &evt); err != nil {
				continue
			}

			if evt.Event == "open" && !isReady {
				isReady = true
				close(ready)
				continue
			}

			if evt.Event == "message" {
				for _, act := range evt.Actions {
					if act.Label == targetLabel {
						postReq, err := http.NewRequestWithContext(ctx, act.Method, act.URL, strings.NewReader(act.Body))
						if err != nil {
							errChan <- err
							return
						}
						for k, v := range act.Headers {
							postReq.Header.Set(k, v)
						}

						postRes, err := http.DefaultClient.Do(postReq)
						if err != nil {
							errChan <- err
							return
						}
						postRes.Body.Close()

						if postRes.StatusCode != http.StatusOK {
							errChan <- fmt.Errorf("action %s failed with status: %d", act.Method, postRes.StatusCode)
						}
						return
					}
				}
				errChan <- fmt.Errorf("action label %q not found in notification", targetLabel)
				return
			}
		}

		if err := scanner.Err(); err != nil {
			errChan <- err
		}
	}()

	return ready, errChan
}

func TestE2E(t *testing.T) {
	ntfyURL := os.Getenv("AUTHFY_E2E_URL")
	ntfyToken := os.Getenv("AUTHFY_E2E_TOKEN")
	if ntfyURL == "" {
		t.Skip("skipping E2E test: AUTHFY_E2E_URL not set")
	}

	tempDir := t.TempDir()
	binPath := filepath.Join(tempDir, "authfy-test")

	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to compile binary: %v\nOutput: %s", err, string(out))
	}

	writeTestConfig := func(t *testing.T) (config.Config, string) {
		t.Helper()
		subDir := t.TempDir()
		logPath := filepath.Join(subDir, "auth.log")
		cfgPath := filepath.Join(subDir, "authfy_config.json")

		cfg := config.Config{
			NtfyURL:              ntfyURL,
			NtfyToken:            ntfyToken,
			NtfyTopicBase:        "e2e-",
			NtfyRequestTopic:     "ssh-2fa",
			AuthTimeout:          2,
			LogPath:              logPath,
			WhitelistedIPs:       []string{"127.0.0.1"},
			NotificationPriority: 3,
		}

		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatalf("failed to marshal config: %v", err)
		}

		if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
			t.Fatalf("failed to write config: %v", err)
		}

		return cfg, cfgPath
	}

	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "unknown"
	}

	t.Run("Whitelist_Accept", func(t *testing.T) {
		cfg, cfgPath := writeTestConfig(t)

		code := runApp(t, binPath, cfgPath, "127.0.0.1")
		if code != 0 {
			t.Fatalf("expected exit code 0, got %d", code)
		}

		logData, err := os.ReadFile(cfg.LogPath)
		if err != nil {
			t.Fatalf("failed to read log file: %v", err)
		}
		wantLog := fmt.Sprintf("WHITELIST_ACCEPT: sshd login for alice@%s from IP 127.0.0.1", hostname)
		if !strings.Contains(string(logData), wantLog) {
			t.Errorf("unexpected log output: %s", string(logData))
		}
	})

	t.Run("Explicit_Accept", func(t *testing.T) {
		cfg, cfgPath := writeTestConfig(t)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		ready, errChan := simulatePhoneAction(ctx, cfg, "Allow")
		select {
		case <-ready:
		case err := <-errChan:
			t.Fatalf("phone responder failed before ready: %v", err)
		case <-ctx.Done():
			t.Fatalf("timed out waiting for phone responder to be ready: %v", ctx.Err())
		}

		code := runApp(t, binPath, cfgPath, "8.8.8.8")
		if code != 0 {
			t.Fatalf("expected exit code 0, got %d", code)
		}

		if err := <-errChan; err != nil {
			t.Fatalf("phone responder error: %v", err)
		}

		logData, err := os.ReadFile(cfg.LogPath)
		if err != nil {
			t.Fatalf("failed to read log file: %v", err)
		}
		wantLog := fmt.Sprintf("EXPLICIT_ACCEPT: sshd login for alice@%s from IP 8.8.8.8", hostname)
		if !strings.Contains(string(logData), wantLog) {
			t.Errorf("unexpected log output: %s", string(logData))
		}
	})

	t.Run("Explicit_Reject", func(t *testing.T) {
		cfg, cfgPath := writeTestConfig(t)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		ready, errChan := simulatePhoneAction(ctx, cfg, "Reject")
		select {
		case <-ready:
		case err := <-errChan:
			t.Fatalf("phone responder failed before ready: %v", err)
		case <-ctx.Done():
			t.Fatalf("timed out waiting for phone responder to be ready: %v", ctx.Err())
		}

		code := runApp(t, binPath, cfgPath, "8.8.8.8")
		if code == 0 {
			t.Fatalf("expected non-zero exit code on explicit reject, got 0")
		}

		if err := <-errChan; err != nil {
			t.Fatalf("phone responder error: %v", err)
		}

		logData, err := os.ReadFile(cfg.LogPath)
		if err != nil {
			t.Fatalf("failed to read log file: %v", err)
		}
		wantLog := fmt.Sprintf("EXPLICIT_REJECT: sshd login for alice@%s from IP 8.8.8.8", hostname)
		if !strings.Contains(string(logData), wantLog) {
			t.Errorf("unexpected log output: %s", string(logData))
		}
	})

	t.Run("Timeout_Implicit_Reject", func(t *testing.T) {
		cfg, cfgPath := writeTestConfig(t)

		code := runApp(t, binPath, cfgPath, "8.8.8.8")
		if code == 0 {
			t.Fatalf("expected non-zero exit code on timeout, got 0")
		}

		logData, err := os.ReadFile(cfg.LogPath)
		if err != nil {
			t.Fatalf("failed to read log file: %v", err)
		}
		wantLog := fmt.Sprintf("IMPLICIT_REJECT: sshd login for alice@%s from IP 8.8.8.8", hostname)
		if !strings.Contains(string(logData), wantLog) {
			t.Errorf("unexpected log output: %s", string(logData))
		}
	})
}

func TestCLI_Behavior(t *testing.T) {
	tempDir := t.TempDir()
	logPath := filepath.Join(tempDir, "auth.log")
	cfgPath := filepath.Join(tempDir, "authfy_config.json")

	cfg := config.Config{
		NtfyURL:              "https://ntfy.example.com",
		NtfyTopicBase:        "test-",
		NtfyRequestTopic:     "ssh-2fa",
		AuthTimeout:          5,
		LogPath:              logPath,
		Syslog:               true,
		WhitelistedIPs:       []string{"127.0.0.1"},
		NotificationPriority: 3,
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("failed to marshal config: %v", err)
	}
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatalf("failed to write config: %v", err)
	}

	makeEnv := func(kv map[string]string) func(string) string {
		return func(k string) string { return kv[k] }
	}

	t.Run("version flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"--version"}, makeEnv(nil), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit code 0, got %d (stderr: %s)", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "authfy ") {
			t.Errorf("unexpected version output: %q", stdout.String())
		}
	})

	t.Run("check valid config", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"-c", cfgPath, "--check"}, makeEnv(nil), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit code 0, got %d (stderr: %s)", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "config OK") {
			t.Errorf("unexpected check output: %q", stdout.String())
		}
	})

	t.Run("check invalid config fails", func(t *testing.T) {
		sl := stubSyslog(t)
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"-c", filepath.Join(tempDir, "missing.json"), "--check"}, makeEnv(nil), &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected non-zero exit code for missing config")
		}
		if sl.dials != 0 {
			t.Errorf("expected --check not to dial syslog, got %d dials", sl.dials)
		}
	})

	t.Run("check invalid users config fails", func(t *testing.T) {
		sl := stubSyslog(t)
		badUsersPath := filepath.Join(tempDir, "bad_users.json")
		raw := `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","users":[{"pam_user":"alice"},{"pam_user":"alice"}]}`
		if err := os.WriteFile(badUsersPath, []byte(raw), 0o600); err != nil {
			t.Fatalf("failed to write config: %v", err)
		}
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"-c", badUsersPath, "--check"}, makeEnv(nil), &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected non-zero exit code for duplicate pam_user")
		}
		if sl.dials != 0 {
			t.Errorf("expected --check not to dial syslog, got %d dials", sl.dials)
		}
	})

	t.Run("long --config flag whitelisted", func(t *testing.T) {
		sl := stubSyslog(t)
		var stdout, stderr bytes.Buffer
		env := makeEnv(map[string]string{"PAM_USER": "alice", "PAM_RHOST": "127.0.0.1", "PAM_TYPE": "auth"})
		code := run(context.Background(), []string{"--config", cfgPath}, env, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit code 0, got %d (stderr: %s)", code, stderr.String())
		}
		if len(sl.infos) != 1 || !strings.Contains(sl.infos[0], "WHITELIST_ACCEPT:") {
			t.Errorf("expected WHITELIST_ACCEPT in syslog infos, got %v", sl.infos)
		}
		if sl.closed != 1 {
			t.Errorf("expected syslog to be closed once, got %d", sl.closed)
		}
	})

	t.Run("short -c flag whitelisted", func(t *testing.T) {
		stubSyslog(t)
		var stdout, stderr bytes.Buffer
		env := makeEnv(map[string]string{"PAM_USER": "alice", "PAM_RHOST": "127.0.0.1", "PAM_TYPE": "auth"})
		code := run(context.Background(), []string{"-c", cfgPath}, env, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit code 0, got %d (stderr: %s)", code, stderr.String())
		}
	})

	t.Run("syslog disabled skips dialing syslog", func(t *testing.T) {
		sl := stubSyslog(t)
		noSyslogPath := filepath.Join(tempDir, "no_syslog.json")
		raw := `{"ntfy_base_url":"https://ntfy.example.com","ntfy_request_topic":"ssh-2fa","syslog":false,"whitelisted_ips":["127.0.0.1"]}`
		if err := os.WriteFile(noSyslogPath, []byte(raw), 0o600); err != nil {
			t.Fatalf("failed to write config: %v", err)
		}
		var stdout, stderr bytes.Buffer
		env := makeEnv(map[string]string{"PAM_USER": "alice", "PAM_RHOST": "127.0.0.1", "PAM_TYPE": "auth"})
		code := run(context.Background(), []string{"-c", noSyslogPath}, env, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit code 0, got %d (stderr: %s)", code, stderr.String())
		}
		if sl.dials != 0 {
			t.Errorf("expected 0 syslog dials when syslog=false, got %d", sl.dials)
		}
	})

	t.Run("empty PAM_TYPE fails closed", func(t *testing.T) {
		sl := stubSyslog(t)
		var stdout, stderr bytes.Buffer
		env := makeEnv(map[string]string{"PAM_USER": "alice", "PAM_RHOST": "127.0.0.1", "PAM_TYPE": ""})
		code := run(context.Background(), []string{"-c", cfgPath}, env, &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected non-zero exit code for empty PAM_TYPE, got 0")
		}
		if len(sl.errs) != 1 || !strings.Contains(sl.errs[0], "unsupported PAM_TYPE") {
			t.Errorf("expected unsupported PAM_TYPE in syslog errs, got %v", sl.errs)
		}
	})

	t.Run("non-auth PAM_TYPE fails closed", func(t *testing.T) {
		stubSyslog(t)
		var stdout, stderr bytes.Buffer
		env := makeEnv(map[string]string{"PAM_USER": "alice", "PAM_RHOST": "127.0.0.1", "PAM_TYPE": "account"})
		code := run(context.Background(), []string{"-c", cfgPath}, env, &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected non-zero exit code for PAM_TYPE=account, got 0")
		}
	})

	t.Run("AUTHFY_CONFIG env var is ignored", func(t *testing.T) {
		sl := stubSyslog(t)
		var stdout, stderr bytes.Buffer
		missingCfg := filepath.Join(tempDir, "missing.json")
		env := makeEnv(map[string]string{
			"AUTHFY_CONFIG": cfgPath,
			"PAM_USER":      "alice",
			"PAM_RHOST":     "127.0.0.1",
			"PAM_TYPE":      "auth",
		})
		code := run(context.Background(), []string{"-c", missingCfg}, env, &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected non-zero exit code when -c points to missing file despite AUTHFY_CONFIG")
		}
		if len(sl.errs) != 1 || !strings.Contains(sl.errs[0], "failed to load config") {
			t.Errorf("expected config load error in syslog errs, got %v", sl.errs)
		}
	})

	t.Run("test flag rejects empty username", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"-c", cfgPath, "--test", "   "}, makeEnv(nil), &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected non-zero exit code for empty --test username")
		}
		if !strings.Contains(stderr.String(), "--test requires a non-empty username") {
			t.Errorf("unexpected stderr: %q", stderr.String())
		}
	})

	t.Run("test and check flags cannot be combined", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"-c", cfgPath, "--check", "--test", "alice"}, makeEnv(nil), &stdout, &stderr)
		if code == 0 {
			t.Fatal("expected non-zero exit code when --check and --test are both set")
		}
		if !strings.Contains(stderr.String(), "--check and --test cannot be used together") {
			t.Errorf("unexpected stderr: %q", stderr.String())
		}
	})
}

func TestRun_MockNtfyFlow(t *testing.T) {
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "unknown"
	}
	wantNotificationMsg := fmt.Sprintf("sshd login for alice@%s from IP 203.0.113.5", hostname)

	tests := []struct {
		name           string
		reply          string
		cancelCtx      bool
		wantExitCode   int
		wantLogEntry   string
		wantFinalTitle string
	}{
		{
			name:           "explicit accept",
			reply:          "ACCEPT",
			wantExitCode:   0,
			wantLogEntry:   "EXPLICIT_ACCEPT: " + wantNotificationMsg,
			wantFinalTitle: "EXPLICIT_ACCEPT",
		},
		{
			name:           "explicit reject",
			reply:          "REJECT",
			wantExitCode:   1,
			wantLogEntry:   "EXPLICIT_REJECT: " + wantNotificationMsg,
			wantFinalTitle: "EXPLICIT_REJECT",
		},
		{
			name:           "signal cancellation updates notification and rejects",
			cancelCtx:      true,
			wantExitCode:   1,
			wantLogEntry:   "IMPLICIT_REJECT: " + wantNotificationMsg,
			wantFinalTitle: "IMPLICIT_REJECT",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sl := stubSyslog(t)
			var (
				mu           sync.Mutex
				sentMessage  string
				sentPriority int
				finalTitle   string
				finalBody    string
			)
			sendReceived := make(chan struct{}, 1)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json"):
					flusher, ok := w.(http.Flusher)
					if !ok {
						t.Error("expected ResponseWriter to implement http.Flusher")
						return
					}
					w.WriteHeader(http.StatusOK)
					fmt.Fprintln(w, `{"event":"open"}`)
					flusher.Flush()

					select {
					case <-sendReceived:
						if tc.reply != "" {
							fmt.Fprintf(w, "{\"event\":\"message\",\"message\":%q}\n", tc.reply)
							flusher.Flush()
						} else {
							<-r.Context().Done()
						}
					case <-r.Context().Done():
					}
				case r.Method == http.MethodPost && r.URL.Path == "/":
					var notif ntfy.Notification
					if err := json.NewDecoder(r.Body).Decode(&notif); err == nil {
						mu.Lock()
						sentMessage = notif.Message
						sentPriority = notif.Priority
						mu.Unlock()
					}
					w.WriteHeader(http.StatusOK)
					select {
					case sendReceived <- struct{}{}:
					default:
					}
				case r.Method == http.MethodPost && r.URL.Path == "/test-ssh-2fa":
					body, _ := io.ReadAll(r.Body)
					mu.Lock()
					finalTitle = r.Header.Get("X-Title")
					finalBody = string(body)
					mu.Unlock()
					w.WriteHeader(http.StatusOK)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			tempDir := t.TempDir()
			logPath := filepath.Join(tempDir, "auth.log")
			cfgPath := filepath.Join(tempDir, "authfy_config.json")
			cfg := config.Config{
				NtfyURL:              server.URL,
				NtfyToken:            "tk_test_token",
				NtfyTopicBase:        "test-",
				NtfyRequestTopic:     "ssh-2fa",
				AuthTimeout:          5,
				LogPath:              logPath,
				Syslog:               true,
				NotificationPriority: 4,
			}
			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatalf("failed to marshal config: %v", err)
			}
			if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
				t.Fatalf("failed to write config: %v", err)
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			if tc.cancelCtx {
				go func() {
					<-sendReceived
					time.Sleep(30 * time.Millisecond)
					cancel()
				}()
			}

			var stdout, stderr bytes.Buffer
			env := func(k string) string {
				switch k {
				case "PAM_USER":
					return "alice"
				case "PAM_RHOST":
					return "203.0.113.5"
				case "PAM_TYPE":
					return "auth"
				case "PAM_SERVICE":
					return "sshd"
				default:
					return ""
				}
			}

			code := run(ctx, []string{"-c", cfgPath}, env, &stdout, &stderr)
			if code != tc.wantExitCode {
				t.Fatalf("expected exit code %d, got %d (stderr: %s)", tc.wantExitCode, code, stderr.String())
			}

			logData, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatalf("failed to read log file: %v", err)
			}
			if !strings.Contains(string(logData), tc.wantLogEntry) {
				t.Errorf("expected log to contain %q, got: %s", tc.wantLogEntry, string(logData))
			}
			if tc.wantExitCode == 0 {
				if !slices.Contains(sl.infos, tc.wantLogEntry) {
					t.Errorf("expected syslog infos to contain %q, got: %v", tc.wantLogEntry, sl.infos)
				}
			} else {
				if !slices.Contains(sl.warnings, tc.wantLogEntry) {
					t.Errorf("expected syslog warnings to contain %q, got: %v", tc.wantLogEntry, sl.warnings)
				}
			}

			mu.Lock()
			gotSentMessage := sentMessage
			gotSentPriority := sentPriority
			gotTitle := finalTitle
			gotFinalBody := finalBody
			mu.Unlock()
			if gotSentMessage != wantNotificationMsg {
				t.Errorf("expected sent notification message %q, got %q", wantNotificationMsg, gotSentMessage)
			}
			if gotSentPriority != 4 {
				t.Errorf("expected sent notification priority 4, got %d", gotSentPriority)
			}
			if gotTitle != tc.wantFinalTitle {
				t.Errorf("expected final notification title %q, got %q", tc.wantFinalTitle, gotTitle)
			}
			if gotFinalBody != wantNotificationMsg {
				t.Errorf("expected final notification body %q, got %q", wantNotificationMsg, gotFinalBody)
			}
		})
	}
}

func TestRun_TestFlagFlow(t *testing.T) {
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "unknown"
	}
	wantNotificationMsg := fmt.Sprintf("authfy-test login for alice@%s from IP test", hostname)

	tests := []struct {
		name           string
		reply          string
		wantExitCode   int
		wantStdout     string
		wantLogEntry   string
		wantFinalTitle string
	}{
		{
			name:           "accept",
			reply:          "ACCEPT",
			wantExitCode:   0,
			wantStdout:     "test authentication accepted",
			wantLogEntry:   "EXPLICIT_ACCEPT: " + wantNotificationMsg,
			wantFinalTitle: "EXPLICIT_ACCEPT",
		},
		{
			name:           "reject",
			reply:          "REJECT",
			wantExitCode:   1,
			wantStdout:     "test authentication rejected",
			wantLogEntry:   "EXPLICIT_REJECT: " + wantNotificationMsg,
			wantFinalTitle: "EXPLICIT_REJECT",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sl := stubSyslog(t)
			var (
				mu          sync.Mutex
				sentNotif   ntfy.Notification
				sentAuthHdr string
				finalTitle  string
				finalBody   string
			)
			sendReceived := make(chan struct{}, 1)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/json"):
					flusher, ok := w.(http.Flusher)
					if !ok {
						t.Error("expected ResponseWriter to implement http.Flusher")
						return
					}
					w.WriteHeader(http.StatusOK)
					fmt.Fprintln(w, `{"event":"open"}`)
					flusher.Flush()

					select {
					case <-sendReceived:
						fmt.Fprintf(w, "{\"event\":\"message\",\"message\":%q}\n", tc.reply)
						flusher.Flush()
					case <-r.Context().Done():
					}
				case r.Method == http.MethodPost && r.URL.Path == "/":
					var notif ntfy.Notification
					if err := json.NewDecoder(r.Body).Decode(&notif); err == nil {
						mu.Lock()
						sentNotif = notif
						sentAuthHdr = r.Header.Get("Authorization")
						mu.Unlock()
					}
					w.WriteHeader(http.StatusOK)
					select {
					case sendReceived <- struct{}{}:
					default:
					}
				case r.Method == http.MethodPost && r.URL.Path == "/alice-ssh-2fa":
					body, _ := io.ReadAll(r.Body)
					mu.Lock()
					finalTitle = r.Header.Get("X-Title")
					finalBody = string(body)
					mu.Unlock()
					w.WriteHeader(http.StatusOK)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()

			tempDir := t.TempDir()
			logPath := filepath.Join(tempDir, "auth.log")
			cfgPath := filepath.Join(tempDir, "authfy_config.json")
			rawCfg := fmt.Sprintf(`{
				"ntfy_base_url": %q,
				"ntfy_token": "tk_global",
				"ntfy_base_topic": "global-",
				"ntfy_request_topic": "ssh-2fa",
				"auth_timeout": 5,
				"log_path": %q,
				"notification_priority": 3,
				"users": [
					{
						"pam_user": "alice",
						"ntfy_token": "tk_alice",
						"ntfy_base_topic": "alice-",
						"notification_priority": 5
					}
				]
			}`, server.URL, logPath)
			if err := os.WriteFile(cfgPath, []byte(rawCfg), 0o600); err != nil {
				t.Fatalf("failed to write config: %v", err)
			}

			var stdout, stderr bytes.Buffer
			// Empty env: --test should not require PAM_* environment variables.
			code := run(context.Background(), []string{"-c", cfgPath, "--test", "alice"}, func(string) string { return "" }, &stdout, &stderr)
			if code != tc.wantExitCode {
				t.Fatalf("expected exit code %d, got %d (stderr: %s)", tc.wantExitCode, code, stderr.String())
			}

			if !strings.Contains(stdout.String(), "sent test notification for user \"alice\"") {
				t.Errorf("expected sent confirmation in stdout, got: %q", stdout.String())
			}
			if !strings.Contains(stdout.String(), tc.wantStdout) {
				t.Errorf("expected %q in stdout, got: %q", tc.wantStdout, stdout.String())
			}

			logData, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatalf("failed to read log file: %v", err)
			}
			if !strings.Contains(string(logData), tc.wantLogEntry) {
				t.Errorf("expected log to contain %q, got: %s", tc.wantLogEntry, string(logData))
			}
			if tc.wantExitCode == 0 {
				if !slices.Contains(sl.infos, tc.wantLogEntry) {
					t.Errorf("expected syslog infos to contain %q, got: %v", tc.wantLogEntry, sl.infos)
				}
			} else {
				if !slices.Contains(sl.warnings, tc.wantLogEntry) {
					t.Errorf("expected syslog warnings to contain %q, got: %v", tc.wantLogEntry, sl.warnings)
				}
			}

			mu.Lock()
			gotNotif := sentNotif
			gotAuthHdr := sentAuthHdr
			gotTitle := finalTitle
			gotFinalBody := finalBody
			mu.Unlock()

			if gotNotif.Title != "Test authentication request" {
				t.Errorf("expected test notification title, got %q", gotNotif.Title)
			}
			if gotNotif.Topic != "alice-ssh-2fa" {
				t.Errorf("expected per-user topic %q, got %q", "alice-ssh-2fa", gotNotif.Topic)
			}
			if gotNotif.Priority != 5 {
				t.Errorf("expected per-user priority 5, got %d", gotNotif.Priority)
			}
			if gotAuthHdr != "Bearer tk_alice" {
				t.Errorf("expected per-user bearer token, got %q", gotAuthHdr)
			}
			if gotNotif.Message != wantNotificationMsg {
				t.Errorf("expected notification message %q, got %q", wantNotificationMsg, gotNotif.Message)
			}
			if gotTitle != tc.wantFinalTitle {
				t.Errorf("expected final title %q, got %q", tc.wantFinalTitle, gotTitle)
			}
			if gotFinalBody != wantNotificationMsg {
				t.Errorf("expected final body %q, got %q", wantNotificationMsg, gotFinalBody)
			}
		})
	}
}

func TestResolveBuildInfo(t *testing.T) {
	tests := []struct {
		name      string
		ver       string
		rev       string
		built     string
		info      *debug.BuildInfo
		wantVer   string
		wantRev   string
		wantBuilt string
	}{
		{
			name:      "nil build info keeps defaults",
			ver:       "dev",
			rev:       "none",
			built:     "unknown",
			info:      nil,
			wantVer:   "dev",
			wantRev:   "none",
			wantBuilt: "unknown",
		},
		{
			name:  "ldflags take precedence over build info",
			ver:   "v1.2.3",
			rev:   "abc1234",
			built: "2026-11-28T00:00:00Z",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "v9.9.9"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "deadbeefcafebabe"},
					{Key: "vcs.time", Value: "2026-01-01T00:00:00Z"},
					{Key: "vcs.modified", Value: "true"},
				},
			},
			wantVer:   "v1.2.3",
			wantRev:   "abc1234",
			wantBuilt: "2026-11-28T00:00:00Z",
		},
		{
			name:  "go install populates module version",
			ver:   "dev",
			rev:   "none",
			built: "unknown",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "v1.4.0"},
			},
			wantVer:   "v1.4.0",
			wantRev:   "none",
			wantBuilt: "unknown",
		},
		{
			name:  "local git build populates vcs revision and time",
			ver:   "dev",
			rev:   "none",
			built: "unknown",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "1234567890abcdef"},
					{Key: "vcs.time", Value: "2026-11-28T12:34:56Z"},
					{Key: "vcs.modified", Value: "false"},
				},
			},
			wantVer:   "dev",
			wantRev:   "1234567",
			wantBuilt: "2026-11-28T12:34:56Z",
		},
		{
			name:  "dirty git working tree appends dirty suffix",
			ver:   "dev",
			rev:   "none",
			built: "unknown",
			info: &debug.BuildInfo{
				Main: debug.Module{Version: "(devel)"},
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "abcdef1234567890"},
					{Key: "vcs.time", Value: "2026-11-28T12:34:56Z"},
					{Key: "vcs.modified", Value: "true"},
				},
			},
			wantVer:   "dev",
			wantRev:   "abcdef1-dirty",
			wantBuilt: "2026-11-28T12:34:56Z",
		},
		{
			name:  "short vcs revision is not truncated",
			ver:   "dev",
			rev:   "none",
			built: "unknown",
			info: &debug.BuildInfo{
				Settings: []debug.BuildSetting{
					{Key: "vcs.revision", Value: "abc12"},
				},
			},
			wantVer:   "dev",
			wantRev:   "abc12",
			wantBuilt: "unknown",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotVer, gotRev, gotBuilt := resolveBuildInfo(tc.ver, tc.rev, tc.built, tc.info)
			if gotVer != tc.wantVer || gotRev != tc.wantRev || gotBuilt != tc.wantBuilt {
				t.Errorf("resolveBuildInfo() = (%q, %q, %q), want (%q, %q, %q)",
					gotVer, gotRev, gotBuilt, tc.wantVer, tc.wantRev, tc.wantBuilt)
			}
		})
	}
}
