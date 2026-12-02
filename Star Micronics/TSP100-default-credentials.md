
# Star Micronics TSP100 Series Rrinters Default Administrative Credentials (`root:public`) Vulnerability Report
> **Vendor**: Star Micronics  
> **Severity**: 🔴 CRITICAL  
> **Base System**: Star Micronics TSP100III  
> **Discovered**: 2026-12-2  
> **Reporter**：@DavCloudz (Zhang Yun)


## Summary

Star Micronics **TSP100** series thermal receipt/label printers ship with a hard-coded
default administrative account **`root` / `public`** that is reachable unauthenticated on
the embedded **Telnet** service (TCP/23) and the **web management interface**
(`http://<IP>/index.htm`). Any attacker with network access to the device can log in with
the default credentials and obtain **full administrative control**: read and modify all
configuration (including network and cloud settings), write to NVRAM, and force a device
reboot — effectively a complete compromise (C:H/I:H/A:H).

## Affected Product

| Field | Value |
|-------|-------|
| Vendor | Star Micronics Co., Ltd. |
| Product | TSP100 series thermal printers (futurePRNT platform) |
| Affected models (network-capable) | TSP143IIILAN, TSP143IIIW (TSP100III), TSP143LAN, TSP113LAN, TSP143IIIBI |
| Component | Embedded Telnet service (TCP/23) and web management interface (TCP/80) |
| Affected version | All firmware versions shipping with factory-default `root:public` (verified on TSP100III; default documented in futurePRNT driver package 7.7.0) |
| Fixed version | Unknown — see Remediation |

## Severity

**CRITICAL — CVSS v3.1: 9.8**
`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

| Metric | Value | Justification |
|--------|-------|---------------|
| Attack Vector (AV) | Network | Reachable over LAN via Telnet 23 / HTTP 80 |
| Attack Complexity (AC) | Low | Default credentials work with no preconditions |
| Privileges Required (PR) | None | No prior authentication required |
| User Interaction (UI) | None | No user action needed |
| Scope (S) | Unchanged | The compromised component is the device itself |
| Confidentiality (C) | High | Full read access to device configuration and stored secrets |
| Integrity (I) | High | Full write access to all settings and NVRAM |
| Availability (A) | High | Attacker can save-and-restart / alter services (DoS) |

## Root Cause

The firmware hard-codes a well-known default administrative account and does not force
(or block) a password change before exposing the management services to the network:

- **CWE-798** — the default credentials `root:public` are a documented "factory setting"
  and are identical across all units of a model line.
- **CWE-1393** — the device ships with, and permits continued use of, default credentials.
- **CWE-287** — authentication relies on a credential that is not secret.
- **CWE-319** — the Telnet path additionally transmits the credentials and session in
  cleartext, allowing passive interception on the local segment.

The default is confirmed in the vendor's own documentation:

> `TelnetScript/Readme_En.txt` (futurePRNT 7.7.0):
> *"Note: The factory setting of the password is 'public'."*

## Proof of Concept

### 1. Telnet (TCP/23)

```text
$ telnet <printer-ip>
login: root
password: public

=== Main Menu ===
  1. ...
  2. System Configuration      <- full admin menu (network, #9100 port, etc.)
  ...
```

The interactive `=== Main Menu ===` / `=== System Configuration Menu ===` gives an
administrator the ability to change network settings, toggle the #9100 raw-print service,
write changes to NVRAM, and restart the device.

### 2. Web management interface (TCP/80)

```text
URL:      http://<printer-ip>/index.htm
Username: root
Password: public
```

Successful login grants the web-based administrative console with the same
configuration control.

### Reproduction

1. Discover a TSP100-series printer on the network (Telnet 23 / HTTP 80 / raw 9100).
2. Connect to the Telnet service or open the web management page.
3. Authenticate with `root` / `public`.
4. Confirm full administrative access (e.g. `System Configuration` menu entry).

## Impact

- **Full device compromise** — read/write of all device configuration and NVRAM.
- **Network pivoting / credential theft** — stored network, SNMP, and Star Micronics
  Cloud configuration can be read and modified.
- **Service disruption (DoS)** — force reboot, disable the #9100 raw-print service, or
  change port settings to break printing.
- **Cleartext credential exposure** — Telnet sessions are sniffable on the LAN.
- Compromised printers are frequently used as a persistence point or a pivot into
  otherwise-isolated POS / back-office segments.

## Remediation

- **Change the default `root` password immediately** on every deployed device.
- **Disable Telnet** and restrict the web management interface to a dedicated management
  VLAN / trusted source IPs (ACLs), or disable it when not required.
- **Enforce HTTPS** for the web console and retire the cleartext Telnet service.
- **Vendor fix (recommended):** Star Micronics should ship units with unique
  per-device passwords (or a forced first-boot password change), disable Telnet by
  default, and require HTTPS for management.

## References

- Star Micronics — TSP100 series: https://www.starmicronics.com/
- futurePRNT 7.7.0 driver package — `TelnetScript/Readme_En.txt` (documents `root`/`public`
  factory password and the `9100Single.sh`/`9100Multi.sh` / `.vbs` Telnet login scripts)
- futurePRNT 7.7.0 — `Readme_En.txt` §12 "TSP100LAN User" (Telnet-based #9100 configuration)

## Timeline

| Date | Event |
|------|-------|
| 2026-12-02 | Vulnerability identified and verified on TSP100III (Telnet + web console) |
| TBD | Vendor notification |
| TBD | CVE requested / GHSA published |

---

## Related finding (host-side, recommend a separate advisory)

The Windows driver for the same product bundles **Xerces-C 2.8.0** (2007), which is
loaded into the Windows print spooler (`spoolsv.exe`, runs as SYSTEM) via the language
monitor chain `SMJLMHOST.dll → TSP100LM/ELM/BLM.dll → Configuration.dll →
xerces-c_2_8.dll`. Xerces-C 2.8.0 has multiple published memory-corruption
vulnerabilities (e.g. CVE-2016-2099, CVE-2016-4463, CVE-2017-12627). This is a distinct
client-side attack surface and should be reported and tracked separately from the
device default-credential issue above.

