# authfy

**authfy** is a lightweight, zero-dependency two-factor PAM helper that uses [ntfy](https://ntfy.sh) push notifications.

When a user logs in and triggers PAM, `authfy` sends an interactive push notification with **Allow** and **Reject** buttons through ntfy and blocks PAM authentication until a response is received or the request goes to timeout.

## Features

- **Zero external Go dependencies** - built purely on the Go 1.27+ stdlib.
- **Race-free approval flow** - subscribes to a single-use UUID response topic and waits for ntfy's `open` confirmation *before* dispatching the push notification to ensure no race conditions or unintentional authorizations occur.
- **IP & CIDR whitelisting** - supports IPv4, IPv6, CIDR ranges, and dual-stack IPv4-mapped IPv6 addresses.
- **Fail2ban-ready audit logging** - writes sanitized and injection-resistant log lines to both syslog (`systemd-journald` under identifier `authfy`) and an optional file log so rejected logins can automatically trigger Fail2ban bans without locking out approved logins if a log sink becomes unavailable.
- **Graceful cancellation** - handles `SIGINT`/`SIGTERM` signals and updates pending notifications accordingly so long as a compatible ntfy server is in use.

## Requirements

- Linux with PAM exec module
- A reachable [ntfy](https://ntfy.sh) server instance (**v2.12+** recommended so `sequence_id` updates notifications)
- **Go 1.27+** to build from source

## Installation

### From Release Binaries

Grab the latest [release](https://github.com/ssarpv/authfy/releases/latest) and install it:

```bash
curl -LO https://github.com/ssarpv/authfy/releases/latest/download/authfy-linux-YOURARCH
curl -LO https://github.com/ssarpv/authfy/releases/latest/download/checksums.txt
sha256sum --ignore-missing -c checksums.txt
sudo install -m 755 authfy-linux-YOURARCH /usr/local/bin/authfy
authfy --version
```

### From Source

```bash
go build -trimpath -ldflags="-s -w" -o authfy ./cmd/authfy
sudo install -m 755 authfy /usr/local/bin/authfy
```

### Via `go install`

```bash
go install github.com/ssarpv/authfy/cmd/authfy@latest
sudo install -m 755 "$(go env GOPATH)/bin/authfy" /usr/local/bin/authfy
```

### Via AUR

```bash
yay -S authfy
```

or

```bash
yay -S authfy-git
```

## Configuration

Create `/etc/authfy/authfy_config.json` or copy the [example](config.example.json). Mark it owned by `root:root` and permissions `0600`:

```bash
sudo install -d -m 700 /etc/authfy
sudo install -m 600 config.example.json /etc/authfy/authfy_config.json
sudo $EDITOR /etc/authfy/authfy_config.json
```

> **WARNING:** `authfy` refuses to start if the configuration file is accessible by non-owners like group or users.

Check your configuration before touching PAM:

```bash
sudo authfy --check
# or with a custom path:
sudo authfy -c /etc/authfy/authfy_config.json --check
```

Send a test authentication notification for a user to verify ntfy connectivity, interactive actions, per-user overrides, and audit logging end-to-end before enabling PAM:

```bash
sudo authfy --test alice
# or with a custom path:
sudo authfy -c /etc/authfy/authfy_config.json --test alice
```

### Configuration Reference

| Field | Required | Default | Description |
| :--- | :---: | :---: | :--- |
| `ntfy_base_url` | Yes | — | Base URL of your ntfy server. |
| `ntfy_token` | No | `""` | Bearer access token for ntfy. |
| `ntfy_username` | No | `""` | Basic auth username (used if `ntfy_token` is empty). |
| `ntfy_password` | No | `""` | Basic auth password (used if `ntfy_token` is empty). |
| `ntfy_base_topic` | No | `""` | Prefix prepended to both request and response topics (e.g., `"authfy-"`). |
| `ntfy_request_topic` | Yes | — | Topic suffix where authentication notifications are published. |
| `auth_timeout` | No | `30` | Seconds to wait for notification interaction before implicitly rejecting (must be `> 0`). |
| `log_path` | No | `""` | Audit log file path. Leave empty to disable file logging. |
| `syslog` | No | `true` | Write audit and error logs to syslog (`authpriv`, captured by `systemd-journald` under identifier `authfy`). |
| `whitelisted_ips` | No | `[]` | IP addresses or CIDR ranges allowed without a push prompt. |
| `notification_priority` | No | `3` | Push notification priority (`1`–`5`, matching ntfy levels). |

## PAM Setup

> **WARNING: Risk of Lockout**
> Always keep an **active session with root permissions** open while testing PAM changes. Verify you can open a *second* session and approve it before closing your backup shell.

1. Add `pam_exec.so` to the desired PAM target `/etc/pam.d/` in the `auth` section:

   ```text
   auth required pam_exec.so /usr/local/bin/authfy --config /etc/authfy/authfy_config.json
   ```

2. Ensure the desired target (e.g., `/etc/ssh/sshd_config`) uses PAM and interactive/keyboard-interactive authentication:

   ```text
   UsePAM yes
   KbdInteractiveAuthentication yes
   ```

3. Make sure to reload the target so the new config is in place

    ```bash
    sudo systemctl reload sshd
    ```

## Fail2ban & Logrotate Integration

Ready-to-use templates are provided under `packaging/`:

```bash
sudo install -m 644 packaging/fail2ban/filter.d/authfy.conf /etc/fail2ban/filter.d/authfy.conf
sudo install -m 644 packaging/fail2ban/jail.d/authfy.conf /etc/fail2ban/jail.d/authfy.conf
sudo install -m 644 packaging/logrotate/authfy /etc/logrotate.d/authfy
sudo systemctl reload fail2ban
```

## Security Considerations

- **Use a dedicated, minimally privileged ntfy token** scoped via ntfy strictly to `<ntfy_base_topic>*` rather than an admin token.
- **Always use HTTPS** for `ntfy_base_url` so credentials and approval actions are encrypted in transit.
- If you find a vulnerability, shoot me a mail via `sarp@vanlakemonstercorp.com` before opening a public issue!

## Development & Testing

Run vet and tests:

```bash
go vet ./...
go test -race -v ./...
```

Run end-to-end tests against a local Docker ntfy instance:

```bash
docker run -d --rm --name authfy-ntfy-e2e -p 127.0.0.1:2586:80 binwiederhier/ntfy:latest serve
AUTHFY_E2E_URL=http://127.0.0.1:2586 go test -race -v -run TestE2E ./cmd/authfy
docker stop authfy-ntfy-e2e
```

## License

Licensed under the GNU General Public License v3.0 or later (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full text.
