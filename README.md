# NameResAudit

[![CI](https://github.com/BegdeBekir/NameResAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/NameResAudit/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Find the multicast and broadcast name resolution that Responder feeds on — without answering anything: which hosts send LLMNR, NBT-NS and mDNS queries and for which names (WPAD included), which hosts run the responders, and whether Group Policy turns LLMNR and NetBIOS name resolution off.**

LLMNR and NBT-NS poisoning is still the first credential an internal test collects. Proving the exposure does not
need poisoning: the queries themselves are the finding. NameResAudit has three independent parts:

* **Passive listening** (`--listen SECONDS`) — joins the LLMNR (224.0.0.252, ff02::1:3) and mDNS (224.0.0.251,
  ff02::fb) groups and listens on the NetBIOS broadcast port, recording every query per source host: the names
  the network fails to resolve in DNS, and above all `wpad`. Nothing is ever answered — this is Responder's
  analyze mode without Responder.
* **Active probes** per target — NBT-NS node status, LLMNR and mDNS queries for the host's own name and address
  show which hosts run the responders (a host that answers LLMNR also asks over LLMNR).
* **Policy** (with a domain account, on DCs) — every GPO's `Registry.pol` on SYSVOL for `EnableMulticast` and
  `EnableNetbios` under `Windows NT\DNSClient`, with LDAP telling which GPOs are linked: is there one that turns
  them off for the domain?

Everything is built in (DNS / NetBIOS wire format, SMB2, NTLM, LDAP); no third-party package.

Step **23** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `nameres-wpad-query` | high | A host looks up WPAD over LLMNR / NBT-NS / mDNS |
| `nameres-llmnr-queries` | medium | A host sends LLMNR queries (names listed) |
| `nameres-nbt-ns-queries` | medium | A host sends NBT-NS broadcast queries |
| `nameres-mdns-queries` | low | A host sends mDNS host-name lookups (service discovery is ignored) |
| `nameres-no-llmnr-gpo` | medium | No linked GPO sets 'Turn off multicast name resolution' |
| `nameres-no-netbios-gpo` | low | No linked GPO sets 'Configure NetBIOS settings' to disabled |
| `nameres-llmnr-enabled` | low | Host answers LLMNR |
| `nameres-netbios-enabled` | low | Host answers NBT-NS |
| `nameres-mdns-enabled` | info | Host answers mDNS |

## How it works

* Passive: UDP 5355 / 5353 multicast group membership and UDP 137 with broadcast reception (root / administrator
  needed for 137). Queries are parsed as DNS / NetBIOS messages; responses, registrations, node-status and browser
  elections are ignored, and so is this machine's own traffic.
* Active: NBSTAT on 137; LLMNR A and PTR queries sent unicast to 5355; mDNS queries sent unicast to 5353. Only a
  real response counts.
* Policy: SYSVOL `Machine\Registry.pol` of every GPO, parsed by a built-in PReg reader; `groupPolicyContainer`
  flags and `gPLink` over LDAP decide whether a GPO applies.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/NameResAudit
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/NameResAudit/releases/latest) and `pip install` it. Without installing: `python -m nameresaudit …` from a checkout.

## Usage

```bash
# watch the segment for five minutes
sudo nameresaudit --listen 300 -o nameres.json

# which hosts run the responders
nameresaudit 10.0.0.0/24

# the domain policy only
nameresaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP --no-probe

# everything at once
sudo nameresaudit --listen 120 10.0.0.0/24 -u alice -H <NT hash> -d CORP -o nameres.md
```

Example output (from the [test lab](#tested-against)):

```text
HOST        KIND   PROTOCOL  NAMES             QUERIES  DOMAIN
----------  -----  --------  ----------------  -------  ------
10.77.0.20  query  LLMNR     fileserv02, wpad  6
10.77.0.20  query  mDNS      printer.local     3
10.77.0.20  query  NBT-NS    PRINTSRV<20>      3
10.77.0.10  host   NBT-NS    DC01                       LAB

SEVERITY  TARGET           FINDING
--------  ---------------  -------------------------------------------------
HIGH      10.77.0.20:5355  10.77.0.20 looks up WPAD over LLMNR
MEDIUM    10.77.0.10:445   No linked GPO turns off LLMNR
MEDIUM    10.77.0.20:137   10.77.0.20 sends NBT-NS queries (PRINTSRV<20>)
MEDIUM    10.77.0.20:5355  10.77.0.20 sends LLMNR queries (fileserv02, wpad)
LOW       10.77.0.10:137   NetBIOS name service enabled on DC01
LOW       10.77.0.10:445   No linked GPO turns off NetBIOS name resolution
LOW       10.77.0.20:5353  10.77.0.20 sends mDNS queries (printer.local)
```

### Tool options

| Option | Meaning |
|---|---|
| `--listen SECONDS` | passive listening time (0 = off) |
| `--iface IP` | local IPv4 address of the interface to listen on |
| `--no-ipv6` | do not join the IPv6 groups |
| `--include-self` | also record this machine's queries |
| `--no-probe` | skip the per-host responder probes |
| `--names` | extra names to ask the responders for |
| `-u / -p / -d / -H` | domain account for the SYSVOL / LDAP policy check |
| `--no-ldap` | do not resolve GPO links |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
portprobe 10.0.0.0/24 -p 137,445 -o scan.json
sudo nameresaudit --listen 300 --from scan.json -u alice -p '...' -d CORP -o nameres.json
wpadcheck / relaysurface                 # what a poisoned lookup leads to
```

## Safety

Never answers, registers or spoofs a name: passive listening, unicast queries for each host's own name and address, SYSVOL reads and LDAP searches only.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Tested with a lab client on 10.77.0.20 that asks for fileserv02 and wpad over LLMNR, PRINTSRV over NBT-NS and printer.local over mDNS, and answers LLMNR / mDNS for its own name; the Samba DC answers NBT-NS and has no LLMNR policy.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | [GPPHunter](https://github.com/BegdeBekir/GPPHunter) | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | **NameResAudit** | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |
| 31 | [TLSAudit](https://github.com/BegdeBekir/TLSAudit) | TLS / SSL audit: SSLv2/v3, TLS 1.0/1.1, weak suites, weak DH, CRIME, renegotiation, fallback SCSV, certificates — direct and STARTTLS |
| 32 | [SSHAudit](https://github.com/BegdeBekir/SSHAudit) | SSH server audit: weak algorithms, Terrapin, weak / DSA / cloned host keys, password and 'none' auth, CVEs |
| 33 | [CleartextAudit](https://github.com/BegdeBekir/CleartextAudit) | Services that take passwords in clear text: Telnet, r-services, FTP, mail before STARTTLS, HTTP Basic / forms, LDAP simple bind |
| 34 | [FTPAudit](https://github.com/BegdeBekir/FTPAudit) | FTP audit: anonymous access and what it exposes, writable folders, FTP bounce, mod_copy, backdoored / vulnerable versions |
| 35 | [NFSAudit](https://github.com/BegdeBekir/NFSAudit) | NFS / ONC RPC audit: exports and who may mount them, root_squash, world-writable exports, exposed files, NIS, legacy RPC daemons |
| 36 | [RemoteAccessAudit](https://github.com/BegdeBekir/RemoteAccessAudit) | Remote-control exposure: VNC without / with weak auth, open X11 displays, Radmin, Citrix, TeamViewer, AnyDesk, pcAnywhere, DameWare |
| 37 | [SMTPAudit](https://github.com/BegdeBekir/SMTPAudit) | Mail server audit: open relay (no DATA ever sent), VRFY / EXPN / RCPT user enumeration, internal spoofing, STARTTLS, NTLM leak, CVEs |
| 38 | [NTPAudit](https://github.com/BegdeBekir/NTPAudit) | NTP server audit: time source and clock offset, mode 6 READVAR, MONLIST amplification (CVE-2013-5211), ntpd CVEs |
| 39 | [PrinterAudit](https://github.com/BegdeBekir/PrinterAudit) | Printer and print server audit: raw / PJL port and file system, IPP job and owner disclosure, CUPS admin and CVEs, LPD |
| 40 | [DBExposure](https://github.com/BegdeBekir/DBExposure) | Database exposure: unauthenticated Redis / MongoDB / Elasticsearch / CouchDB / Cassandra / ClickHouse / InfluxDB / Memcached, PostgreSQL trust, missing TLS, SQL Server / Oracle versions |

## License

MIT — see [LICENSE](LICENSE).
