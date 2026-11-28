// SPDX-FileCopyrightText: 2026 sarp
// SPDX-License-Identifier: GPL-3.0-or-later

package ntfy

// Action defines an interactive button attached to a ntfy notification.
type Action struct {
	Action  string            `json:"action"`
	Label   string            `json:"label"`
	URL     string            `json:"url"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body"`
	Clear   bool              `json:"clear"`
}

// Notification represents a JSON notification payload published to ntfy.
type Notification struct {
	Topic      string   `json:"topic,omitempty"`
	Title      string   `json:"title,omitempty"`
	Message    string   `json:"message,omitempty"`
	SequenceID string   `json:"sequence_id,omitempty"`
	Actions    []Action `json:"actions,omitempty"`
	Priority   int      `json:"priority,omitempty"`
}

// StreamResponse represents an event emitted by a ntfy JSON stream.
type StreamResponse struct {
	Event   string `json:"event"`
	Message string `json:"message"`
}
