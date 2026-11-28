// SPDX-FileCopyrightText: 2026 sarp
// SPDX-License-Identifier: GPL-3.0-or-later

// Command authfy is a PAM exec 2FA authenticator backed by ntfy push notifications.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"uuid"

	"github.com/ssarpv/authfy/internal/auth"
	"github.com/ssarpv/authfy/internal/config"
	"github.com/ssarpv/authfy/internal/ntfy"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("authfy", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		cfgPath     string
		showVersion bool
		checkConfig bool
		testUser    string
	)
	fs.StringVar(&cfgPath, "config", config.DefaultConfigPath, "path to configuration file")
	fs.StringVar(&cfgPath, "c", config.DefaultConfigPath, "path to configuration file (shorthand)")
	fs.BoolVar(&showVersion, "version", false, "print version information and exit")
	fs.BoolVar(&showVersion, "v", false, "print version information and exit (shorthand)")
	fs.BoolVar(&checkConfig, "check", false, "validate configuration file and exit")
	fs.StringVar(&testUser, "test", "", "send a test authentication notification for the specified user")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	if showVersion {
		fmt.Fprintf(stdout, "authfy %s (commit %s, built %s)\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>\n", version, commit, date)
		return 0
	}

	testMode := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "test" {
			testMode = true
		}
	})

	if testMode && checkConfig {
		fmt.Fprintln(stderr, "authfy: --check and --test cannot be used together")
		return 1
	}

	if testMode {
		testUser = strings.TrimSpace(testUser)
		if testUser == "" {
			fmt.Fprintln(stderr, "authfy: --test requires a non-empty username")
			return 1
		}
	}

	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "unknown"
	}

	var request auth.Request
	if testMode {
		request = auth.Request{
			User:       testUser,
			RHost:      "test",
			PAMType:    "auth",
			PAMService: "authfy-test",
			RequestID:  uuid.New().String(),
			Hostname:   hostname,
		}
	} else {
		request = auth.Request{
			User:       getenv("PAM_USER"),
			RHost:      getenv("PAM_RHOST"),
			PAMType:    getenv("PAM_TYPE"),
			PAMService: getenv("PAM_SERVICE"),
			RequestID:  uuid.New().String(),
			Hostname:   hostname,
		}
	}

	cfg, err := config.Load(cfgPath, request.User)
	if err != nil {
		fmt.Fprintf(stderr, "authfy: failed to load config: %v\n", err)
		return 1
	}

	if checkConfig {
		fmt.Fprintln(stdout, "config OK")
		return 0
	}

	if request.PAMType != "auth" {
		fmt.Fprintf(stderr, "authfy: unsupported PAM_TYPE %q\n", request.PAMType)
		return 1
	}

	if !testMode && cfg.IsWhitelisted(request.RHost) {
		auth.RecordWhitelist(&request, cfg, stderr)
		return 0
	}

	ntfyClient := ntfy.NewClient(cfg)
	responseTopic := fmt.Sprintf("%s%s", cfg.NtfyTopicBase, request.RequestID)
	actionURL := ntfyClient.BuildTopicURL(responseTopic)
	actionHeaders := ntfyClient.ActionHeaders()

	title := "Authentication request"
	if testMode {
		title = "Test authentication request"
	}

	notification := ntfy.Notification{
		Topic:    fmt.Sprintf("%s%s", cfg.NtfyTopicBase, cfg.NtfyRequestTopic),
		Message:  request.NotificationMessage(),
		Title:    title,
		Priority: cfg.NotificationPriority,
		Actions: []ntfy.Action{
			{
				Action:  "http",
				Label:   "Allow",
				URL:     actionURL,
				Method:  "POST",
				Headers: actionHeaders,
				Body:    "ACCEPT",
				Clear:   false,
			},
			{
				Action:  "http",
				Label:   "Reject",
				URL:     actionURL,
				Method:  "POST",
				Headers: actionHeaders,
				Body:    "REJECT",
				Clear:   false,
			},
		},
		SequenceID: request.RequestID,
	}

	sub, err := ntfyClient.Subscribe(ctx, request.RequestID)
	if err != nil {
		fmt.Fprintf(stderr, "authfy: failed to subscribe to response topic: %v\n", err)
		auth.RecordReject(context.Background(), nil, &request, cfg, true, stderr)
		return 1
	}
	defer sub.Close()

	if err := ntfyClient.Send(ctx, notification); err != nil {
		fmt.Fprintf(stderr, "authfy: failed to send notification: %v\n", err)
		auth.RecordReject(context.Background(), nil, &request, cfg, true, stderr)
		return 1
	}

	if testMode {
		fmt.Fprintf(stdout, "authfy: sent test notification for user %q to %s (waiting up to %ds for response)...\n",
			request.User, ntfyClient.BuildTopicURL(notification.Topic), cfg.AuthTimeout)
	}

	response, err := sub.Wait()

	// Use a fresh short-lived context for the final notification update so it still
	// completes even if the parent context was cancelled by SIGTERM/SIGINT.
	updateCtx, cancelUpdate := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelUpdate()

	if err != nil {
		fmt.Fprintf(stderr, "authfy: failed waiting for response: %v\n", err)
		auth.RecordReject(updateCtx, ntfyClient, &request, cfg, true, stderr)
		return 1
	}

	switch strings.TrimSpace(response) {
	case "ACCEPT":
		auth.RecordAccept(updateCtx, ntfyClient, &request, cfg, false, stderr)
		if testMode {
			fmt.Fprintln(stdout, "authfy: test authentication accepted")
		}
		return 0
	case "REJECT":
		auth.RecordReject(updateCtx, ntfyClient, &request, cfg, false, stderr)
		if testMode {
			fmt.Fprintln(stdout, "authfy: test authentication rejected")
		}
		return 1
	default:
		auth.RecordReject(updateCtx, ntfyClient, &request, cfg, true, stderr)
		if testMode {
			fmt.Fprintln(stdout, "authfy: test authentication timed out or received invalid response")
		}
		return 1
	}
}
