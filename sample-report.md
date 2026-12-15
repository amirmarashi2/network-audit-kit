# Network Audit Report

## R1-EDGE  (r1.cfg)

**Score: 12/100 (Grade F)** — 5 high, 6 medium, 4 low

### High

- **No enable secret configured**  `[ENABLE-SECRET]`
  - Evidence: `missing: enable secret`
  - Fix: Set a strong 'enable secret' (type 8/9 hash preferred over type 5).
- **Plaintext password in config**  `[PLAINTEXT-PASSWORD]`
  - Evidence: `password cisco`
  - Fix: Replace with 'secret' and enable 'service password-encryption' as a stop-gap.
- **Plaintext password in config**  `[PLAINTEXT-PASSWORD]`
  - Evidence: `password cisco`
  - Fix: Replace with 'secret' and enable 'service password-encryption' as a stop-gap.
- **SNMPv2 community string configured (RW!)**  `[SNMP-COMMUNITY]`
  - Evidence: `snmp-server community private RW`
  - Fix: Use SNMPv3 with authPriv; at minimum rotate the community and restrict with an ACL.
- **Telnet is allowed on VTY lines**  `[VTY-TELNET]`
  - Evidence: `transport input telnet`
  - Fix: Restrict VTY to SSH: 'transport input ssh' and 'ip ssh version 2'.

### Medium

- **AAA is not enabled**  `[AAA]`
  - Evidence: `missing: aaa new-model`
  - Fix: Enable 'aaa new-model' and centralize auth (TACACS+/RADIUS) or at least local secret.
- **Unencrypted HTTP management server enabled**  `[HTTP-SERVER]`
  - Evidence: `ip http server`
  - Fix: Disable 'ip http server' unless required; prefer 'ip http secure-server'.
- **No remote syslog host configured**  `[LOGGING-HOST]`
  - Evidence: `missing: logging host`
  - Fix: Ship logs to a collector: 'logging host <ip>' and 'logging trap informational'.
- **SNMPv2 community string configured**  `[SNMP-COMMUNITY]`
  - Evidence: `snmp-server community public RO`
  - Fix: Use SNMPv3 with authPriv; at minimum rotate the community and restrict with an ACL.
- **VTY lines not restricted by an ACL**  `[VTY-ACL]`
  - Evidence: `missing under line vty: access-class`
  - Fix: Apply an ACL to VTY: 'access-class MGMT in' with management subnets only.
- **Idle sessions never time out (exec-timeout 0 0)**  `[VTY-TIMEOUT]`
  - Evidence: `exec-timeout 0 0`
  - Fix: Set 'exec-timeout 10 0' (or 5 0) on console and VTY lines.

### Low

- **No login banner**  `[BANNER]`
  - Evidence: `missing: banner motd`
  - Fix: Add a 'banner motd' with an authorized-access notice.
- **CDP is not disabled globally**  `[CDP]`
  - Evidence: `missing: no cdp run`
  - Fix: Disable CDP on edge/uplink ports or globally with 'no cdp run' if not needed.
- **No local log buffer configured**  `[LOGGING-BUFFER]`
  - Evidence: `missing: logging buffered`
  - Fix: Add 'logging buffered 16384' and 'service timestamps log datetime msec'.
- **No NTP server configured**  `[NTP]`
  - Evidence: `missing: ntp server`
  - Fix: Configure NTP so logs and certificates have accurate timestamps.

## SW1-ACCESS  (sw1.cfg)

**Score: 100/100 (Grade A)** — 0 high, 0 medium, 0 low

No issues found by the current rule set.
