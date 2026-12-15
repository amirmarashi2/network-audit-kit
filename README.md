# Network Audit Kit

Small, dependency-free toolkit to back up device configs and audit them for
common security and operational issues.

## Files

| File | What it does |
|---|---|
| `audit.py` | Offline auditor — reads `.cfg` files and prints a scored markdown/JSON report. Python stdlib only. |
| `collect.py` | Pulls `show running-config` from devices over SSH (requires `netmiko`). |
| `samples/` | Two sample Cisco IOS configs: `r1.cfg` (bad) and `sw1.cfg` (clean). |

## Quick start

```bash
git clone https://github.com/amirmarashi2/network-audit-kit.git
cd network-audit-kit

# audit the sample configs
python audit.py samples

# audit your own exported configs and save the report
python audit.py configs/ -o report.md

# machine-readable output
python audit.py configs/ --json
```

### Collecting configs from live devices (optional)

```bash
pip install netmiko
# edit devices.json with your inventory first
python collect.py devices.json -o configs/
python audit.py configs/ -o report.md
```

`devices.json`:

```json
[
  {
    "name": "r1",
    "device_type": "cisco_ios",
    "host": "192.0.2.1",
    "username": "netops",
    "password": "***",
    "port": 22
  }
]
```

## Checks included

| Check | Severity | What it flags |
|---|---|---|
| `VTY-TELNET` | high | Telnet allowed on VTY lines |
| `ENABLE-SECRET` | high | No `enable secret` |
| `PLAINTEXT-PASSWORD` | high | Plaintext passwords in config |
| `WEAK-PASSWORD` | high | Type 7 (reversible) passwords |
| `SNMP-COMMUNITY` | medium/high | SNMPv2 community strings (RW = high) |
| `HTTP-SERVER` | medium | `ip http server` enabled |
| `LOGGING-HOST` | medium | No remote syslog host |
| `VTY-ACL` | medium | No `access-class` on VTY |
| `VTY-TIMEOUT` | medium | `exec-timeout 0 0` |
| `AAA` | medium | `aaa new-model` not enabled |
| `LOGGING-BUFFER` | low | No local log buffer |
| `NTP` | low | No NTP server |
| `BANNER` | low | No login banner |
| `CDP` | low | CDP not disabled globally |
| `PORT-SECURITY` | low | Access ports without port-security |
| `VLAN1-MGMT` | low | Management on default VLAN 1 |

Scoring: starts at 100, subtracts 10 per high, 5 per medium, 2 per low.
Grades: A ≥ 90, B ≥ 75, C ≥ 55, D ≥ 35, F < 35.

## Notes

- The checks are regex-based on Cisco IOS-style syntax. They are a starting
  point, not a replacement for a full review — extend `CHECKS` for your own rules.
- `collect.py` uses `read_timeout=60`; large configs on slow links may need more.
- Never commit real configs or `devices.json` credentials to a public repo.
