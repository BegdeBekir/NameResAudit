import argparse
import struct

import pytest

from nameresaudit import _dns as dns
from nameresaudit import _gpo as gpo
from nameresaudit import _netbios as nb
from nameresaudit import cli


def args(**kw):
    a = argparse.Namespace(timeout=0.1, names=[], user=None, password=None, domain="", hashes=None, anonymous_sysvol=False, no_ldap=False,
                           smb_port=445)
    a.__dict__.update(kw)
    return a


# --- DNS / NetBIOS wire format ------------------------------------------------------------------------------------------

def test_dns_query_roundtrip():
    m = dns.parse(dns.query("wpad.corp.local", dns.AAAA, tid=7, rd=False))
    assert m.id == 7 and not m.is_response and m.questions == [("wpad.corp.local", dns.AAAA, 1)]


def test_dns_response_with_compression():
    q = dns.query("host.corp.local", dns.A, tid=1)
    ans = bytes([0xC0, 12]) + struct.pack(">HHIH", dns.A, 1, 60, 4) + bytes([10, 0, 0, 5])
    cname = bytes([0xC0, 12]) + struct.pack(">HHIH", dns.CNAME, 1, 60, 6) + bytes([3]) + b"www" + bytes([0xC0, 17])
    data = q[:2] + struct.pack(">HHHHH", 0x8180, 1, 2, 0, 0) + q[12:] + ans + cname
    m = dns.parse(data)
    assert m.is_response and m.rcode_name == "NOERROR" and m.ra
    assert m.answers[0].data == "10.0.0.5" and m.answers[1].data == "www.corp.local"


def test_dns_rejects_loops_and_garbage():
    with pytest.raises(dns.DNSError):
        dns.parse(b"short")
    loop = struct.pack(">HHHHHH", 1, 0, 1, 0, 0, 0) + bytes([0xC0, 12]) + struct.pack(">HH", 1, 1)
    with pytest.raises(dns.DNSError):
        dns.parse(loop)


def test_srv_soa_txt():
    def rr(t, rdata):
        return bytes([0xC0, 12]) + struct.pack(">HHIH", t, 1, 1, len(rdata)) + rdata
    q = dns.query("corp.local", dns.ANY, tid=2)
    srv = struct.pack(">HHH", 0, 100, 389) + dns.encode_name("dc1.corp.local")
    soa = dns.encode_name("dc1.corp.local") + dns.encode_name("hostmaster.corp.local") + struct.pack(">IIIII", 5, 900, 600, 86400, 3600)
    txt = bytes([5]) + b"v=spf"
    data = q[:2] + struct.pack(">HHHHH", 0x8400, 1, 3, 0, 0) + q[12:] + rr(dns.SRV, srv) + rr(dns.SOA, soa) + rr(dns.TXT, txt)
    a = dns.parse(data).answers
    assert a[0].data == (0, 100, 389, "dc1.corp.local") and a[1].data[:3] == ("dc1.corp.local", "hostmaster.corp.local", 5)
    assert a[2].data == ["v=spf"] and dns.parse(data).aa


def test_netbios_name_encoding():
    enc = nb.encode_name("PRINTSRV", 0x20)
    assert len(enc) == 32 and nb.decode_name(enc.decode()) == ("PRINTSRV", 0x20)
    with pytest.raises(ValueError):
        nb.decode_name("wpad")
    m = dns.parse(nb.name_query("fs02", 0x20))
    assert m.flags & 0x0010 and nb.decode_name(m.questions[0][0]) == ("FS02", 0x20)


# --- passive --------------------------------------------------------------------------------------------------------------

def test_decode_query_llmnr_and_mdns():
    assert cli.decode_query("llmnr", dns.query("fileserv02", dns.A)) == ["fileserv02"]
    assert cli.decode_query("mdns", dns.query("_ipp._tcp.local", dns.PTR)) == ["_ipp._tcp.local (PTR)"]
    resp = bytearray(dns.query("x", dns.A))
    resp[2] |= 0x80
    assert cli.decode_query("llmnr", bytes(resp)) == [] and cli.decode_query("llmnr", b"junk") == []


def test_decode_query_nbtns_skips_browser_and_nbstat():
    assert cli.decode_query("nbt-ns", nb.name_query("PRINTSRV")) == ["PRINTSRV<20>"]
    assert cli.decode_query("nbt-ns", nb.name_query("CORP", 0x1D)) == []
    assert cli.decode_query("nbt-ns", nb.nbstat_request()) == []
    reg = bytearray(nb.name_query("WS01"))
    reg[2] = 0x28  # opcode 5 = registration
    assert cli.decode_query("nbt-ns", bytes(reg)) == []


def test_passive_results():
    seen = {("10.0.0.20", "llmnr"): {"names": {"fileserv02": 4, "wpad": 2}},
            ("10.0.0.20", "nbt-ns"): {"names": {"PRINTSRV<20>": 3}},
            ("10.0.0.30", "mdns"): {"names": {"_googlecast._tcp.local (PTR)": 9}},
            ("10.0.0.31", "mdns"): {"names": {"nas.local": 1}}}
    rows, findings = cli.passive_results(seen)
    assert len(rows) == 4 and rows[0]["count"] in (3, 6, 9, 1)
    by = {(f.host, f.check): f.severity for f in findings}
    assert by[("10.0.0.20", "nameres-llmnr-queries")] == "medium"
    assert by[("10.0.0.20", "nameres-wpad-query")] == "high"
    assert by[("10.0.0.20", "nameres-nbt-ns-queries")] == "medium"
    assert by[("10.0.0.31", "nameres-mdns-queries")] == "low"
    assert ("10.0.0.30", "nameres-mdns-queries") not in by  # service discovery only


def test_wpad_over_nbtns():
    _, findings = cli.passive_results({("10.0.0.9", "nbt-ns"): {"names": {"WPAD<00>": 1}}})
    assert "nameres-wpad-query" in {f.check for f in findings}


# --- active ---------------------------------------------------------------------------------------------------------------

def test_probe_host_all_on(monkeypatch):
    monkeypatch.setattr(cli.nb, "nbstat", lambda h, t: {"computer": "WS01", "domain": "CORP", "mac": "00:11:22:33:44:55"})
    asked = []

    def udp(host, data, port, timeout):
        asked.append((port, dns.parse(data).questions[0][0]))
        r = bytearray(data)
        r[2] |= 0x80
        return bytes(r)
    monkeypatch.setattr(cli.dns, "udp", udp)
    row, findings = cli.probe_host("10.0.0.5", args())
    assert row["protocol"] == "NBT-NS, LLMNR, mDNS" and row["names"] == "WS01" and row["domain"] == "CORP"
    assert {f.check: f.severity for f in findings} == {"nameres-llmnr-enabled": "low", "nameres-netbios-enabled": "low",
                                                       "nameres-mdns-enabled": "info"}
    assert (5355, "WS01") in asked and (5353, "WS01.local") in asked


def test_probe_host_ptr_only(monkeypatch):
    monkeypatch.setattr(cli.nb, "nbstat", lambda h, t: None)
    monkeypatch.setattr(cli.dns, "udp", lambda h, d, p, t: (bytes([d[0], d[1], d[2] | 0x80]) + d[3:]) if p == 5355 and
                        dns.parse(d).questions[0][1] == dns.PTR else None)
    row, findings = cli.probe_host("10.0.0.6", args())
    assert row["protocol"] == "LLMNR" and [f.check for f in findings] == ["nameres-llmnr-enabled"]


def test_probe_host_silent(monkeypatch):
    monkeypatch.setattr(cli.nb, "nbstat", lambda h, t: None)
    monkeypatch.setattr(cli.dns, "udp", lambda *a: None)
    assert cli.probe_host("10.0.0.7", args()) is None


# --- policy ---------------------------------------------------------------------------------------------------------------

def policy(guid, **vals):
    return gpo.Policy(guid, "", machine=gpo.parse_pol(gpo.build_pol([(cli.DNSCLIENT, k, gpo.REG_DWORD, v) for k, v in vals.items()])))


def run_policy(monkeypatch, pols, info=None):
    monkeypatch.setattr(cli.gpo, "read_policies", lambda h, a: pols)
    monkeypatch.setattr(cli.gpo, "ldap_info", lambda h, a: info or {})
    return cli.policy_check("10.0.0.10", args(user="alice", password="x"))


def test_no_policy(monkeypatch):
    rows, findings = run_policy(monkeypatch, [gpo.Policy("{A}")])
    assert rows == [] and {f.check: f.severity for f in findings} == {"nameres-no-llmnr-gpo": "medium", "nameres-no-netbios-gpo": "low"}


def test_llmnr_disabled_by_linked_gpo(monkeypatch):
    info = {"{A}": {"name": "Hardening", "flags": 0, "links": ["DC=corp,DC=local"]}}
    rows, findings = run_policy(monkeypatch, [policy("{A}", EnableMulticast=0, EnableNetbios=0)], info)
    assert rows[0]["names"] == "Hardening" and rows[0]["applies"] is True and findings == []


def test_unlinked_gpo_does_not_count(monkeypatch):
    info = {"{A}": {"name": "Draft", "flags": 0, "links": []}}
    _, findings = run_policy(monkeypatch, [policy("{A}", EnableMulticast=0)], info)
    assert "nameres-no-llmnr-gpo" in {f.check for f in findings}


def test_gpo_enabling_llmnr(monkeypatch):
    _, findings = run_policy(monkeypatch, [policy("{A}", EnableMulticast=1)])
    assert "nameres-no-llmnr-gpo" in {f.check for f in findings}


def test_without_ldap_unknown_links_count(monkeypatch):
    rows, findings = run_policy(monkeypatch, [policy("{A}", EnableMulticast=0)])
    assert rows[0]["applies"] is None and "nameres-no-llmnr-gpo" not in {f.check for f in findings}


def test_sysvol_unreadable(monkeypatch):
    assert run_policy(monkeypatch, None) is None


def test_parser():
    a = cli.parser().parse_args(["--listen", "30", "--names", "a,b"])
    assert a.listen == 30 and a.names == ["a", "b"]
