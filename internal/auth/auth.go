// SPDX-FileCopyrightText: 2026 sarp
// SPDX-License-Identifier: GPL-3.0-or-later

// Package auth records PAM authentication decisions to ntfy, the local audit log, and syslog.
package auth

import (
	"context"
	"fmt"
	"io"
	"log/syslog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ssarpv/authfy/internal/config"
	"github.com/ssarpv/authfy/internal/ntfy"
)

// SyslogWriter writes messages to syslog at standard severity levels.
// *syslog.Writer from the standard library implements this interface.
type SyslogWriter interface {
	Info(m string) error
	Warning(m string) error
	Err(m string) error
	Close() error
}

// DialSyslog connects to the local syslog daemon (captured by systemd-journald
// on systemd hosts) using the AUTHPRIV facility and "authfy" identifier.
func DialSyslog() (SyslogWriter, error) {
	return syslog.New(syslog.LOG_AUTHPRIV|syslog.LOG_INFO, "authfy")
}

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
// writes an ACCEPT audit log entry to the configured log file and syslog.
// Non-fatal errors are written to errOut and syslog.
func RecordAccept(ctx context.Context, client *ntfy.Client, request *Request, cfg *config.Config, isImplicit bool, sysLog SyslogWriter, errOut io.Writer) {
	responseType := "EXPLICIT"
	if isImplicit {
		responseType = "IMPLICIT"
	}

	if client != nil {
		if err := client.Update(ctx, cfg.NtfyRequestTopic, request.RequestID, ntfy.Notification{
			Message: request.NotificationMessage(),
			Title:   fmt.Sprintf("%s_ACCEPT", responseType),
		}); err != nil {
			logWarning(sysLog, errOut, "failed to update notification: %v", err)
		}
	}

	writeAuditLog(request, cfg, true, responseType, sysLog, errOut)
}

// RecordWhitelist writes a WHITELIST_ACCEPT audit log entry to the configured
// log file and syslog.
func RecordWhitelist(request *Request, cfg *config.Config, sysLog SyslogWriter, errOut io.Writer) {
	writeAuditLog(request, cfg, true, "WHITELIST", sysLog, errOut)
}

// RecordReject updates the pending ntfy notification (when client is non-nil) and
// writes a REJECT audit log entry to the configured log file and syslog.
// Non-fatal errors are written to errOut and syslog.
func RecordReject(ctx context.Context, client *ntfy.Client, request *Request, cfg *config.Config, isImplicit bool, sysLog SyslogWriter, errOut io.Writer) {
	responseType := "EXPLICIT"
	if isImplicit {
		responseType = "IMPLICIT"
	}

	if client != nil {
		if err := client.Update(ctx, cfg.NtfyRequestTopic, request.RequestID, ntfy.Notification{
			Message: request.NotificationMessage(),
			Title:   fmt.Sprintf("%s_REJECT", responseType),
		}); err != nil {
			logWarning(sysLog, errOut, "failed to update notification: %v", err)
		}
	}

	writeAuditLog(request, cfg, false, responseType, sysLog, errOut)
}

func logWarning(sysLog SyslogWriter, w io.Writer, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if w != nil {
		fmt.Fprintf(w, "authfy: %s\n", msg)
	}
	if sysLog != nil {
		_ = sysLog.Warning(msg)
	}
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

func formatAuditEntry(request *Request, isAccepted bool, responseType string) string {
	acceptance := "REJECT"
	if isAccepted {
		acceptance = "ACCEPT"
	}
	return fmt.Sprintf(
		"%s_%s: %s login for %s@%s from IP %s",
		responseType,
		acceptance,
		sanitizeLogField(request.PAMService),
		sanitizeLogField(request.User),
		sanitizeLogField(request.Hostname),
		sanitizeRHost(request.RHost),
	)
}

func writeAuditLog(request *Request, cfg *config.Config, isAccepted bool, responseType string, sysLog SyslogWriter, errOut io.Writer) {
	if err := writeToLog(request, cfg, isAccepted, responseType); err != nil {
		logWarning(sysLog, errOut, "failed to write auth log: %v", err)
	}
	if err := writeToSyslog(sysLog, formatAuditEntry(request, isAccepted, responseType), isAccepted); err != nil {
		if errOut != nil {
			fmt.Fprintf(errOut, "authfy: failed to write syslog: %v\n", err)
		}
	}
}

func writeToSyslog(sysLog SyslogWriter, entry string, isAccepted bool) error {
	if sysLog == nil {
		return nil
	}
	if isAccepted {
		return sysLog.Info(entry)
	}
	return sysLog.Warning(entry)
}

func writeToLog(request *Request, cfg *config.Config, isAccepted bool, responseType string) error {
	if strings.TrimSpace(cfg.LogPath) == "" {
		return nil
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
	_, err = fmt.Fprintf(f, "%s %s\n", timestamp, formatAuditEntry(request, isAccepted, responseType))
	return err
}
