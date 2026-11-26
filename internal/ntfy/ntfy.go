// SPDX-FileCopyrightText: 2026 sarp
// SPDX-License-Identifier: GPL-3.0-or-later

// Package ntfy implements an HTTP client for publishing, updating, and
// subscribing to ntfy push notifications.
package ntfy

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ssarpv/authfy/internal/config"
)

// Client communicates with a ntfy server over HTTP.
type Client struct {
	HTTPClient      *http.Client
	StreamingClient *http.Client
	URL             string
	Token           string
	Username        string
	Password        string
	TopicBase       string
	Timeout         time.Duration
}

// NewClient constructs a Client from the provided configuration.
func NewClient(cfg *config.Config) *Client {
	return &Client{
		HTTPClient:      &http.Client{Timeout: 5 * time.Second},
		StreamingClient: &http.Client{Timeout: 0},
		URL:             cfg.NtfyURL,
		Token:           cfg.NtfyToken,
		Username:        cfg.NtfyUsername,
		Password:        cfg.NtfyPassword,
		TopicBase:       cfg.NtfyTopicBase,
		Timeout:         cfg.Timeout(),
	}
}

// BuildTopicURL joins the configured base URL with topic, avoiding duplicate slashes.
func (c *Client) BuildTopicURL(topic string) string {
	base := strings.TrimRight(c.URL, "/")
	topic = strings.TrimLeft(topic, "/")
	if topic == "" {
		return base + "/"
	}
	return base + "/" + topic
}

// AuthorizationHeader returns the HTTP Authorization header value for the configured
// credentials, preferring Bearer tokens over HTTP Basic authentication.
func (c *Client) AuthorizationHeader() string {
	if c.Token != "" {
		return "Bearer " + c.Token
	}
	if c.Username != "" && c.Password != "" {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(c.Username+":"+c.Password))
	}
	return ""
}

// ActionHeaders returns HTTP headers to attach to interactive ntfy actions.
func (c *Client) ActionHeaders() map[string]string {
	if authHeader := c.AuthorizationHeader(); authHeader != "" {
		return map[string]string{"Authorization": authHeader}
	}
	return nil
}

// AddAuthorization attaches the configured Authorization header to req if credentials exist.
func (c *Client) AddAuthorization(req *http.Request) *http.Request {
	if authHeader := c.AuthorizationHeader(); authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	return req
}

// Send publishes a JSON notification payload to the ntfy server.
func (c *Client) Send(ctx context.Context, notif Notification) error {
	body, err := json.Marshal(notif)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BuildTopicURL(""), strings.NewReader(string(body)))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	c.AddAuthorization(req)

	res, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return fmt.Errorf("server responded with code %d: %s", res.StatusCode, strings.TrimSpace(string(respBody)))
	}

	return nil
}

// Subscription represents an active ntfy JSON event stream.
type Subscription struct {
	res     *http.Response
	scanner *bufio.Scanner
	ctx     context.Context
	cancel  context.CancelFunc
}

// Subscribe opens a JSON event stream on <TopicBase><topic> and blocks until
// ntfy confirms the stream with an "open" event. Callers must close the returned
// Subscription when finished.
func (c *Client) Subscribe(parentCtx context.Context, topic string) (*Subscription, error) {
	ctx, cancel := context.WithTimeout(parentCtx, c.Timeout)

	endpoint := fmt.Sprintf("%s/json", c.BuildTopicURL(c.TopicBase+topic))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		cancel()
		return nil, err
	}

	c.AddAuthorization(req)

	res, err := c.StreamingClient.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}

	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		res.Body.Close()
		cancel()
		return nil, fmt.Errorf("server responded with code %d: %s", res.StatusCode, strings.TrimSpace(string(body)))
	}

	scanner := bufio.NewScanner(res.Body)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var parsed StreamResponse
		if err := json.Unmarshal(line, &parsed); err != nil {
			continue
		}

		if parsed.Event == "open" {
			return &Subscription{
				res:     res,
				scanner: scanner,
				ctx:     ctx,
				cancel:  cancel,
			}, nil
		}
	}

	err = scanner.Err()
	res.Body.Close()
	cancel()
	if err != nil {
		return nil, err
	}

	return nil, errors.New("stream closed before open event")
}

// Wait blocks until the next "message" event arrives on the stream, the
// subscription times out, or the context is cancelled. On timeout it returns
// an empty message and a nil error.
func (s *Subscription) Wait() (string, error) {
	for s.scanner.Scan() {
		line := s.scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var parsed StreamResponse
		if err := json.Unmarshal(line, &parsed); err != nil {
			continue
		}

		if parsed.Event == "message" {
			return parsed.Message, nil
		}
	}

	if err := s.scanner.Err(); err != nil {
		if errors.Is(s.ctx.Err(), context.DeadlineExceeded) {
			return "", nil
		}
		return "", err
	}

	return "", nil
}

// Close cancels the subscription context and closes the underlying HTTP stream.
func (s *Subscription) Close() error {
	s.cancel()
	return s.res.Body.Close()
}

// Update replaces an existing notification identified by sequenceID on <TopicBase><topic>.
func (c *Client) Update(ctx context.Context, topic string, sequenceID string, updatedNotification Notification) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BuildTopicURL(c.TopicBase+topic), strings.NewReader(updatedNotification.Message))
	if err != nil {
		return err
	}
	c.AddAuthorization(req)
	req.Header.Set("X-Sequence-ID", sequenceID)
	req.Header.Set("X-Title", updatedNotification.Title)

	res, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return fmt.Errorf("server responded with code %d: %s", res.StatusCode, strings.TrimSpace(string(respBody)))
	}

	return nil
}
