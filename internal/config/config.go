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
	"strings"
	"time"
)

// DefaultConfigPath is the default filesystem path for the authfy JSON config.
const DefaultConfigPath = "/etc/authfy/authfy_config.json"

// Config holds runtime settings loaded from the authfy configuration file.
type Config struct {
	NtfyURL          string   `json:"ntfy_base_url"`
	NtfyToken        string   `json:"ntfy_token"`
	NtfyUsername     string   `json:"ntfy_username"`
	NtfyPassword     string   `json:"ntfy_password"`
	NtfyTopicBase    string   `json:"ntfy_base_topic"`
	NtfyRequestTopic string   `json:"ntfy_request_topic"`
	AuthTimeout      int      `json:"auth_timeout"`
	LogPath          string   `json:"log_path"`
	WhitelistedIPs   []string `json:"whitelisted_ips"`
}

// Load opens, checks permissions on, decodes, and validates the JSON config file at cfgPath.
// If cfgPath is empty, DefaultConfigPath is used.
func Load(cfgPath string) (*Config, error) {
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

	cfg := &Config{
		AuthTimeout: 30,
	}

	decoder := json.NewDecoder(file)
	if err := decoder.Decode(cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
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
