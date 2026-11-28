// SPDX-FileCopyrightText: 2026 sarp
// SPDX-License-Identifier: GPL-3.0-or-later

// Package config loads and validates authfy configuration files.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
)

// DefaultConfigPath is the default filesystem path for the authfy JSON config.
const DefaultConfigPath = "/etc/authfy/authfy_config.json"

// Config holds runtime settings loaded from the authfy configuration file.
type Config struct {
	NtfyURL              string   `json:"ntfy_base_url"`
	NtfyToken            string   `json:"ntfy_token"`
	NtfyUsername         string   `json:"ntfy_username"`
	NtfyPassword         string   `json:"ntfy_password"`
	NtfyTopicBase        string   `json:"ntfy_base_topic"`
	NtfyRequestTopic     string   `json:"ntfy_request_topic"`
	AuthTimeout          int      `json:"auth_timeout"`
	LogPath              string   `json:"log_path"`
	Syslog               bool     `json:"syslog"`
	WhitelistedIPs       []string `json:"whitelisted_ips"`
	NotificationPriority int      `json:"notification_priority"`
}

type userConfig struct {
	PAMUser              string `json:"pam_user"`
	NtfyToken            string `json:"ntfy_token"`
	NtfyUsername         string `json:"ntfy_username"`
	NtfyPassword         string `json:"ntfy_password"`
	NtfyTopicBase        string `json:"ntfy_base_topic"`
	NtfyRequestTopic     string `json:"ntfy_request_topic"`
	NotificationPriority *int   `json:"notification_priority"`
}

type rawConfig struct {
	Config
	Users []userConfig `json:"users"`
}

// Load opens, checks permissions on, decodes, and validates the JSON config file at cfgPath.
// If cfgPath is empty, DefaultConfigPath is used. If user matches an entry in users,
// its non-empty fields override the top-level defaults.
func Load(cfgPath string, user string) (*Config, error) {
	if cfgPath == "" {
		cfgPath = DefaultConfigPath
	}

	file, err := os.Open(cfgPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("config path %q is not a regular file", cfgPath)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("config file %q has insecure permissions %04o; must not be accessible by group or others (expected 0600 or 0400)", cfgPath, perm)
	}
	expectedUID := uint32(os.Geteuid())
	expectedGID := uint32(os.Getegid())
	if expectedUID == 0 {
		expectedGID = 0
	}
	if err := checkOwnership(cfgPath, info, expectedUID, expectedGID); err != nil {
		return nil, err
	}

	raw := rawConfig{
		Config: Config{
			AuthTimeout:          30,
			NotificationPriority: 3,
			Syslog:               true,
		},
	}

	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&raw); err != nil {
		return nil, err
	}
	if err := raw.Config.Validate(); err != nil {
		return nil, err
	}
	if err := validateUsers(raw.Config, raw.Users); err != nil {
		return nil, err
	}

	cfg := raw.Config
	if user != "" {
		if userIndex := slices.IndexFunc(raw.Users, func(u userConfig) bool { return u.PAMUser == user }); userIndex != -1 {
			applyUser(&cfg, raw.Users[userIndex])
		}
	}

	return &cfg, nil
}

func checkOwnership(cfgPath string, info os.FileInfo, expectedUID, expectedGID uint32) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("config file %q: unable to determine file ownership", cfgPath)
	}
	if stat.Uid != expectedUID || stat.Gid != expectedGID {
		return fmt.Errorf("config file %q has insecure ownership UID: %d GID: %d; expected %d:%d", cfgPath, stat.Uid, stat.Gid, expectedUID, expectedGID)
	}
	return nil
}

func validateUsers(base Config, users []userConfig) error {
	seen := make(map[string]struct{}, len(users))
	for i, u := range users {
		if strings.TrimSpace(u.PAMUser) == "" {
			return fmt.Errorf("users[%d]: pam_user is required", i)
		}
		if _, exists := seen[u.PAMUser]; exists {
			return fmt.Errorf("users[%d]: duplicate pam_user %q", i, u.PAMUser)
		}
		seen[u.PAMUser] = struct{}{}

		resolved := base
		applyUser(&resolved, u)
		if err := resolved.Validate(); err != nil {
			return fmt.Errorf("users[%d] (%s): %w", i, u.PAMUser, err)
		}
	}
	return nil
}

func applyUser(cfg *Config, u userConfig) {
	if u.NtfyToken != "" {
		cfg.NtfyToken = u.NtfyToken
		cfg.NtfyUsername = ""
		cfg.NtfyPassword = ""
	} else if u.NtfyUsername != "" || u.NtfyPassword != "" {
		cfg.NtfyToken = ""
		cfg.NtfyUsername = u.NtfyUsername
		cfg.NtfyPassword = u.NtfyPassword
	}
	if u.NtfyTopicBase != "" {
		cfg.NtfyTopicBase = u.NtfyTopicBase
	}
	if u.NtfyRequestTopic != "" {
		cfg.NtfyRequestTopic = u.NtfyRequestTopic
	}
	if u.NotificationPriority != nil {
		cfg.NotificationPriority = *u.NotificationPriority
	}
}

// Validate checks that required fields are present and well-formed.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.NtfyURL) == "" {
		return errors.New("ntfy_base_url is required")
	}
	parsedURL, err := url.ParseRequestURI(c.NtfyURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return fmt.Errorf("ntfy_base_url %q must be a valid http or https URL", c.NtfyURL)
	}
	if strings.TrimSpace(c.NtfyRequestTopic) == "" {
		return errors.New("ntfy_request_topic is required")
	}
	if c.AuthTimeout <= 0 {
		return fmt.Errorf("auth_timeout must be greater than 0, got %d", c.AuthTimeout)
	}
	if c.NotificationPriority < 1 || c.NotificationPriority > 5 {
		return fmt.Errorf("notification_priority must be between 1 and 5, got %d", c.NotificationPriority)
	}
	for _, entry := range c.WhitelistedIPs {
		trimmed := strings.TrimSpace(entry)
		if _, err := netip.ParsePrefix(trimmed); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(trimmed); err == nil {
			continue
		}
		return fmt.Errorf("invalid whitelisted_ips entry %q", entry)
	}
	return nil
}

// Timeout returns the configured authentication timeout as a time.Duration.
func (c *Config) Timeout() time.Duration {
	return time.Duration(c.AuthTimeout) * time.Second
}

// IsWhitelisted reports whether rhost matches any configured IP address or CIDR prefix.
func (c *Config) IsWhitelisted(rhost string) bool {
	if rhost == "" {
		return false
	}

	rawIP, err := netip.ParseAddr(strings.TrimSpace(rhost))
	if err != nil {
		return false
	}
	ip := rawIP.Unmap()

	for _, entry := range c.WhitelistedIPs {
		entry = strings.TrimSpace(entry)
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			if prefix.Contains(ip) || prefix.Contains(rawIP) {
				return true
			}
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil && addr.Unmap() == ip {
			return true
		}
	}
	return false
}
