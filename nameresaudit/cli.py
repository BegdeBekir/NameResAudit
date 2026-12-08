"""NameResAudit — multicast / broadcast name resolution (LLMNR, NBT-NS, mDNS): which hosts send poisonable queries and for
which names (passive listening, Responder's analyze mode without the responder), which hosts run the responders, and
whether Group Policy turns LLMNR and NetBIOS name resolution off. Never answers a query."""
from __future__ import annotations

import argparse
import asyncio
import functools
import select
import socket
import struct
import time

from . import __version__
from . import _core as core
from . import _dns as dns
from . import _gpo as gpo
from . import _netbios as nb

DNSCLIENT = "Software\\Policies\\Microsoft\\Windows NT\\DNSClient"
LLMNR_V4, LLMNR_V6, MDNS_V4, MDNS_V6 = "224.0.0.252", "ff02::1:3", "224.0.0.251", "ff02::fb"
WPAD = ("wpad", "wpad.local")


# --- passive ------------------------------------------------------------------------------------------------------------

def _mcast4(port: int, group: str, iface: str):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    s.bind(("", port))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(iface or "0.0.0.0"))
    return s


def _mcast6(port: int, group: str):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    s.bind(("", port))
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, group) + struct.pack("@I", 0))
    return s


def _bcast(port: int):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind(("", port))
    return s


def decode_query(proto: str, data: bytes) -> list:
    """Names asked in a query packet ([] for responses, registrations and junk)."""
    try:
        m = dns.parse(data)
    except dns.DNSError:
        return []
    if m.is_response or m.opcode != 0:
        return []
    out = []
    for name, qtype, _ in m.questions:
        if proto == "nbt-ns":
            if qtype == 0x21:  # NBSTAT (node status), not a lookup
                continue
            try:
                n, suffix = nb.decode_name(name.split(".")[0])
            except ValueError:
                continue
            if n in ("*", "") or suffix in (0x1D, 0x1E, 0x01):  # node status and browser traffic are not lookups
                continue
            out.append("%s<%02X>" % (n, suffix))
        else:
            out.append("%s (%s)" % (name, dns.TYPES.get(qtype & 0x7FFF, qtype)) if qtype not in (1, 28) else name)
    return out


def listen(seconds: float, iface: str = "", ipv6: bool = True, ignore=()) -> tuple[dict, list]:
    """Returns ({(src, proto): {"names": {name: count}, "first": t}}, [socket errors])."""
    socks, errors = {}, []
    for proto, maker in (("llmnr", lambda: _mcast4(5355, LLMNR_V4, iface)), ("mdns", lambda: _mcast4(5353, MDNS_V4, iface)),
                         ("nbt-ns", lambda: _bcast(137))):
        try:
            socks[maker()] = proto
        except OSError as e:
            errors.append("%s: %s" % (proto, e))
    if ipv6 and socket.has_ipv6:
        for proto, maker in (("llmnr", lambda: _mcast6(5355, LLMNR_V6)), ("mdns", lambda: _mcast6(5353, MDNS_V6))):
            try:
                socks[maker()] = proto
            except OSError as e:
                core.debug("%s over IPv6: %s" % (proto, e))
    seen: dict = {}
    end = time.monotonic() + seconds
    try:
        while socks and time.monotonic() < end:
            ready, _, _ = select.select(list(socks), [], [], min(1.0, max(0.0, end - time.monotonic())))
            for s in ready:
                try:
                    data, addr = s.recvfrom(9000)
                except OSError:
                    continue
                src = addr[0].split("%")[0]
                if src in ignore:
                    continue
                names = decode_query(socks[s], data)
                if not names:
                    continue
                e = seen.setdefault((src, socks[s]), {"names": {}, "first": time.time()})
                for n in names:
                    e["names"][n] = e["names"].get(n, 0) + 1
    finally:
        for s in socks:
            s.close()
    return seen, errors


def local_ips() -> set:
    out = {"127.0.0.1", "::1"}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            out.add(info[4][0])
    except OSError:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        out.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    return out


def passive_results(seen: dict) -> tuple[list, list]:
    rows, findings = [], []
    sev = {"llmnr": "medium", "nbt-ns": "medium", "mdns": "low"}
    label = {"llmnr": "LLMNR", "nbt-ns": "NBT-NS", "mdns": "mDNS"}
    port = {"llmnr": 5355, "nbt-ns": 137, "mdns": 5353}
    for (src, proto), e in sorted(seen.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        names = sorted(e["names"], key=lambda n: -e["names"][n])
        rows.append({"kind": "query", "host": src, "protocol": label[proto], "names": ", ".join(names[:20]),
                     "count": sum(e["names"].values())})
        lookups = [n for n in names if not (proto == "mdns" and n.startswith("_"))]  # mDNS service discovery is not a lookup
        if lookups:
            findings.append(core.Finding(src, port[proto], "nameres-%s-queries" % proto, "%s sends %s queries (%s)" % (src, label[proto],
                                         ", ".join(lookups[:3]) + (", ..." if len(lookups) > 3 else "")), sev[proto],
                                         "%s asked the local segment to resolve %d name(s) over %s. Anyone on the segment can answer "
                                         "and receive the connection — with NTLM authentication for SMB / HTTP clients (Responder, "
                                         "Inveigh)." % (src, len(lookups), label[proto]), {"names": lookups[:50], "protocol": label[proto]},
                                         "Disable LLMNR (GPO 'Turn off multicast name resolution'), NetBIOS over TCP/IP (DHCP option "
                                         "001 / adapter setting) and mDNS where not needed; fix the DNS records the clients miss."))
        wp = [n for n in lookups if n.split("<")[0].split(" ")[0].lower().rstrip(".") in WPAD]
        if wp:
            findings.append(core.Finding(src, port[proto], "nameres-wpad-query", "%s looks up WPAD over %s" % (src, label[proto]), "high",
                                         "The host searches for a proxy auto-config server by broadcasting 'wpad'. An attacker who answers "
                                         "becomes the browser proxy and can request NTLM authentication from every HTTP client of the host.",
                                         {"names": wp, "protocol": label[proto]},
                                         "Create a DNS record for wpad (or a GQBL-protected entry), disable 'Automatically detect "
                                         "settings', and disable LLMNR / NBT-NS."))
    return rows, findings


# --- active -------------------------------------------------------------------------------------------------------------

def llmnr_probe(host: str, names: list, timeout: float) -> bool:
    """Windows answers LLMNR only for its own name (A) and its own address (PTR)."""
    qs = [dns.query(n, dns.A, rd=False) for n in names] + [dns.query(dns.reverse_name(host), dns.PTR, rd=False)]
    for q in qs:
        r = dns.udp(host, q, 5355, timeout)
        if r:
            try:
                if dns.parse(r).is_response:
                    return True
            except dns.DNSError:
                pass
    return False


def mdns_probe(host: str, names: list, timeout: float) -> bool:
    qs = [dns.query(n + ".local", dns.A, tid=0, rd=False) for n in names] + [dns.query(dns.reverse_name(host), dns.PTR, tid=0, rd=False)]
    for q in qs:
        r = dns.udp(host, q, 5353, timeout)
        if r:
            try:
                if dns.parse(r).is_response:
                    return True
            except dns.DNSError:
                pass
    return False


def probe_host(host: str, args) -> tuple[dict, list] | None:
    t = args.timeout
    st = nb.nbstat(host, t)
    names = [st["computer"]] if st and st.get("computer") else []
    names += [n for n in args.names if n not in names]
    llmnr = llmnr_probe(host, names, t)
    mdns = mdns_probe(host, names, t)
    if not (st or llmnr or mdns):
        return None
    row = {"kind": "host", "host": host, "protocol": ", ".join(p for p, on in (("NBT-NS", st), ("LLMNR", llmnr), ("mDNS", mdns)) if on),
           "names": names[0] if names else "", "count": "", "domain": (st or {}).get("domain", "")}
    f = []
    if llmnr:
        f.append(core.Finding(host, 5355, "nameres-llmnr-enabled", "LLMNR enabled on %s" % (names[0] if names else host), "low",
                              "The host answers LLMNR, so it also resolves names over LLMNR when DNS fails — its lookups can be "
                              "poisoned on the local segment.", {"names": names},
                              "Disable LLMNR with the 'Turn off multicast name resolution' policy."))
    if st:
        f.append(core.Finding(host, 137, "nameres-netbios-enabled", "NetBIOS name service enabled on %s" % (names[0] if names else host),
                              "low", "The host answers NBT-NS node status, so NetBIOS over TCP/IP is on and its NetBIOS lookups fall back "
                              "to broadcasts that anyone on the segment can answer.", {"nbstat": {k: st[k] for k in ("computer", "domain", "mac")}},
                              "Disable NetBIOS over TCP/IP (DHCP option 001 = 0x2, or the 'Configure NetBIOS settings' policy)."))
    if mdns:
        f.append(core.Finding(host, 5353, "nameres-mdns-enabled", "mDNS responder on %s" % (names[0] if names else host), "info",
                              "The host answers mDNS; Windows also sends mDNS lookups for single-label names.", {"names": names},
                              "Disable mDNS where not needed (EnableMDNS=0 under Dnscache\\Parameters)."))
    return row, f


# --- policy -------------------------------------------------------------------------------------------------------------

def policy_check(host: str, args) -> tuple[list, list] | None:
    pols = gpo.read_policies(host, args)
    if pols is None:
        return None
    info = gpo.ldap_info(host, args) if not args.no_ldap else {}
    rows, llmnr_off, nbt_off = [], [], []
    for p in pols:
        em, en = p.get(DNSCLIENT, "EnableMulticast"), p.get(DNSCLIENT, "EnableNetbios")
        if em is None and en is None:
            continue
        i = info.get(p.guid)
        applies = None if not i else bool(i["links"]) and not i["flags"] & 2
        name = (i or {}).get("name") or p.name or p.guid
        rows.append({"kind": "policy", "host": host, "protocol": "GPO", "names": name,
                     "count": "", "domain": "", "gpo": p.guid, "enable_multicast": em, "enable_netbios": en, "applies": applies})
        if applies is not False:
            if em == 0:
                llmnr_off.append(name)
            if en == 0:
                nbt_off.append(name)
    f = []
    if not llmnr_off:
        f.append(core.Finding(host, 445, "nameres-no-llmnr-gpo", "No linked GPO turns off LLMNR", "medium",
                              "No Group Policy object on SYSVOL that is linked and applies to computers sets EnableMulticast=0, so "
                              "domain computers keep LLMNR on unless it is disabled another way (image, script, Intune).",
                              {"gpos_checked": len(pols), "policies": [r["names"] for r in rows]},
                              "Computer Configuration > Administrative Templates > Network > DNS Client > Turn off multicast name "
                              "resolution = Enabled, linked at the domain root."))
    if not nbt_off:
        f.append(core.Finding(host, 445, "nameres-no-netbios-gpo", "No linked GPO turns off NetBIOS name resolution", "low",
                              "No applied GPO sets 'Configure NetBIOS settings' (EnableNetbios=0). NetBIOS over TCP/IP is normally "
                              "disabled per adapter or with DHCP option 001, which this check cannot see — confirm on the clients.",
                              {"gpos_checked": len(pols)},
                              "Disable NetBIOS over TCP/IP with DHCP option 001 (0x2) or the DNS Client 'Configure NetBIOS settings' policy."))
    return rows, f


# --- run ----------------------------------------------------------------------------------------------------------------

async def run(args) -> int:
    targets = core.build_targets(args, services=("netbios-ns", "llmnr", "mdns", "smb", "microsoft-ds"), ports=(137, 445, 5355, 5353))
    hosts = list(dict.fromkeys(t.host for t in targets))
    if not hosts and not args.listen:
        raise core.TargetError("give targets to probe and / or --listen SECONDS to watch the segment")
    report = core.Report("nameresaudit", __version__, targets=len(hosts))
    tasks = []
    if args.listen:
        core.info("nameresaudit: listening %ds for LLMNR / NBT-NS / mDNS queries (nothing is answered)" % args.listen, args.quiet)
        mine = local_ips() if not args.include_self else set()
        tasks.append(asyncio.to_thread(listen, args.listen, args.iface, not args.no_ipv6, mine))
    if hosts and not args.no_probe:
        tasks.append(core.run_all(hosts, functools.partial(probe_host, args=args), args.concurrency, args.rate, not args.quiet, "hosts"))
    if hosts and (args.user is not None or args.anonymous_sysvol):
        tasks.append(core.run_all(hosts, functools.partial(policy_check, args=args), 4, 0, False, "policy"))
    out = await asyncio.gather(*tasks)
    k = 0
    if args.listen:
        seen, errors = out[0]
        for e in errors:
            core.warn("cannot listen for %s (run as root / administrator, or stop the local service using the port)" % e)
        rows, findings = passive_results(seen)
        report.results += rows
        report.findings += findings
        k = 1
    if hosts and not args.no_probe:
        for r in out[k]:
            if r:
                report.results.append(r[0])
                report.findings += r[1]
        k += 1
    if hosts and (args.user is not None or args.anonymous_sysvol):
        done = False
        for r in out[k]:
            if r and not done:  # every DC serves the same SYSVOL: one policy verdict
                report.results += r[0]
                report.findings += r[1]
                done = True
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("kind", "KIND"), ("protocol", "PROTOCOL"), ("names", "NAMES"), ("count", "QUERIES"), ("domain", "DOMAIN")]


def parser():
    p = core.base_parser("nameresaudit", "LLMNR / NBT-NS / mDNS: passive listening for poisonable queries (never answered), responders "
                         "per host, and whether Group Policy turns them off.", __version__,
                         epilog="examples:\n  nameresaudit --listen 300\n  nameresaudit 10.0.0.0/24\n"
                                "  nameresaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP --no-probe")
    g = p.add_argument_group("options")
    g.add_argument("--listen", type=int, default=0, metavar="SECONDS", help="listen passively for SECONDS (needs root for port 137 / 5355)")
    g.add_argument("--iface", default="", metavar="IP", help="local IPv4 address of the interface to listen on (default all)")
    g.add_argument("--no-ipv6", action="store_true", help="do not join the IPv6 LLMNR / mDNS groups")
    g.add_argument("--include-self", action="store_true", help="also record queries sent by this machine")
    g.add_argument("--no-probe", action="store_true", help="do not probe the targets (policy check only)")
    g.add_argument("--names", type=lambda s: [x for x in s.split(",") if x], default=[],
                   help="extra host names to ask the LLMNR / mDNS responders for")
    g.add_argument("--smb-port", type=int, default=445)
    a = p.add_argument_group("credentials (read the LLMNR / NetBIOS policy from SYSVOL on targets that are DCs)")
    a.add_argument("-u", "--user")
    a.add_argument("-p", "--password")
    a.add_argument("-d", "--domain", default="")
    a.add_argument("-H", "--hashes", help="NT hash (LM:NT or NT)")
    a.add_argument("--no-ldap", action="store_true", help="do not look up GPO names and links over LDAP")
    a.add_argument("--ldaps", action="store_true", help=argparse.SUPPRESS)
    a.add_argument("--ldap-port", type=int, default=0, help=argparse.SUPPRESS)
    a.add_argument("--anonymous-sysvol", action="store_true", help="try SYSVOL without credentials")
    p.set_defaults(timeout=2.0, concurrency=64, no_targets_ok=lambda a: bool(a.listen))
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)

