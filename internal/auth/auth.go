// SPDX-FileCopyrightText: 2026 sarp
// SPDX-License-Identifier: GPL-3.0-or-later

// Package auth records PAM authentication decisions to ntfy and the local audit log.
package auth

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ssarpv/authfy/internal/config"
	"github.com/ssarpv/authfy/internal/ntfy"
)

// Request holds metadata for a single PAM authentication attempt.
type Request struct {
	User       string
	RHost      string
	PAMType    string
	PAMService string
	RequestID  string
	Hostname   string
}

// NotificationMessage formats a human-readable summary of the authentication request
// for push notifications.
func (r *Request) NotificationMessage() string {
	service := strings.TrimSpace(r.PAMService)
	hostname := strings.TrimSpace(r.Hostname)
	if hostname == "" {
		hostname = "unknown"
	}
	if service == "" {
		return fmt.Sprintf("Login for %s@%s from IP %s", r.User, hostname, r.RHost)
	}
	return fmt.Sprintf("%s login for %s@%s from IP %s", service, r.User, hostname, r.RHost)
}

// RecordAccept updates the pending ntfy notification (when client is non-nil) and
// writes an ACCEPT audit log entry. Non-fatal errors are written to errOut.
func RecordAccept(ctx context.Context, client *ntfy.Client, request *Request, cfg *config.Config, isImplicit bool, errOut io.Writer) {
	responseType := "EXPLICIT"
	if isImplicit {
		responseType = "IMPLICIT"
	}

	if client != nil {
		if err := client.Update(ctx, cfg.NtfyRequestTopic, request.RequestID, ntfy.Notification{
			Message: request.NotificationMessage(),
			Title:   fmt.Sprintf("%s_ACCEPT", responseType),
		}); err != nil {
			logWarning(errOut, "failed to update notification: %v", err)
		}
	}

	if err := writeToLog(request, cfg, true, responseType); err != nil {
		logWarning(errOut, "failed to write auth log: %v", err)
	}
}

// RecordWhitelist writes a WHITELIST_ACCEPT audit log entry.
func RecordWhitelist(request *Request, cfg *config.Config, errOut io.Writer) {
	if err := writeToLog(request, cfg, true, "WHITELIST"); err != nil {
		logWarning(errOut, "failed to write auth log: %v", err)
	}
}

// RecordReject updates the pending ntfy notification (when client is non-nil) and
// writes a REJECT audit log entry. Non-fatal errors are written to errOut.
func RecordReject(ctx context.Context, client *ntfy.Client, request *Request, cfg *config.Config, isImplicit bool, errOut io.Writer) {
	responseType := "EXPLICIT"
	if isImplicit {
		responseType = "IMPLICIT"
	}

	if client != nil {
		if err := client.Update(ctx, cfg.NtfyRequestTopic, request.RequestID, ntfy.Notification{
			Message: request.NotificationMessage(),
			Title:   fmt.Sprintf("%s_REJECT", responseType),
		}); err != nil {
			logWarning(errOut, "failed to update notification: %v", err)
		}
	}

	if err := writeToLog(request, cfg, false, responseType); err != nil {
		logWarning(errOut, "failed to write auth log: %v", err)
	}
}

func logWarning(w io.Writer, format string, args ...any) {
	if w == nil {
		return
	}
	fmt.Fprintf(w, "authfy: "+format+"\n", args...)
}

func sanitizeLogField(value string) string {
	if value == "" {
		return "-"
	}
	return strings.Map(func(r rune) rune {
		if r <= 0x20 || r >= 0x7f {
			return '_'
		}
		return r
	}, value)
}

func sanitizeRHost(rhost string) string {
	if addr, err := netip.ParseAddr(strings.TrimSpace(rhost)); err == nil {
		return addr.Unmap().String()
	}
	return sanitizeLogField(rhost)
}

func writeToLog(request *Request, cfg *config.Config, isAccepted bool, responseType string) error {
	if strings.TrimSpace(cfg.LogPath) == "" {
		return nil
	}

	acceptance := "REJECT"
	if isAccepted {
		acceptance = "ACCEPT"
	}

	logDir := filepath.Dir(cfg.LogPath)
	if err := os.MkdirAll(logDir, 0o750); err != nil {
		return err
	}

	f, err := os.OpenFile(cfg.LogPath, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()

	timestamp := time.Now().Format(time.RFC3339)
	_, err = fmt.Fprintf(
		f,
		"%s %s_%s: %s login for %s@%s from IP %s\n",
		timestamp,
		responseType,
		acceptance,
		sanitizeLogField(request.PAMService),
		sanitizeLogField(request.User),
		sanitizeLogField(request.Hostname),
		sanitizeRHost(request.RHost),
	)
	return err
}
