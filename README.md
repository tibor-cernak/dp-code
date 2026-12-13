# dp

Lightweight network device monitoring agent and server, written in Go. Developed as the practical part of a diploma thesis on vulnerability management / asset inventory.

## Components

- **probe** (`cmd/probe`) - runs as a service on monitored machines (Windows, Linux). Collects OS info and installed-app inventory, reports to the server over a custom TCP/UDP protocol.
- **server** (`cmd/server`) - receives probe reports, stores device inventory in SQLite, matches installed software against CVE data, and serves a web UI.

## Vulnerability matching

Installed software and OS versions are matched against CVE data, enriched with CVSS, EPSS, and CISA KEV.

## Building

```
make build      # server
make probe      # linux probe
make probe-windows
```

See `Makefile` for the full list of targets.
