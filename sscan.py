#!/usr/bin/env python3
# SSCAN — passive website security scanner.
# Copyright (C) 2026 SSCAN (https://sscan.dev)
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License v3.0 as published by the
# Free Software Foundation. See the LICENSE file for the full text.
# Scan only websites you own or are authorized to test.
"""
SSCAN - passive website security scanner.

Checks what anyone on the internet can already see about a website:
HTTPS and certificate, security headers, cookies, CDN shielding,
software fingerprints and email spoofing protection (SPF / DMARC).

Passive only: it reads public information, like a browser or a mail server.
Scan only websites you own or are authorized to test.

Usage:
    python3 sscan.py example.com
    python3 sscan.py example.com --fast --no-color
    python3 sscan.py example.com --json report.json

No dependencies: Python 3.8+ standard library only (works on Kali, macOS,
Windows and Termux).
"""

import argparse
import datetime as dt
import json
import os
import re
import shutil
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "0.1.0"
UA = f"SSCAN/{VERSION} (+passive security check)"
TIMEOUT = 10

BANNER_BIG = (
    "███████╗███████╗ ██████╗ █████╗ ███╗   ██╗\n"
    "██╔════╝██╔════╝██╔════╝██╔══██╗████╗  ██║\n"
    "███████╗███████╗██║     ███████║██╔██╗ ██║\n"
    "╚════██║╚════██║██║     ██╔══██║██║╚██╗██║\n"
    "███████║███████║╚██████╗██║  ██║██║ ╚████║\n"
    "╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝\n"
)
BANNER_SMALL = BANNER_BIG

# --------------------------------------------------------------------- output

class Out:
    def __init__(self, color=True, fast=False, slow=False):
        self.color = color
        self.fast = fast
        self.slow = slow          # --slow: dramatic pacing for the live web scan
        self.findings = []  # (level, title, detail, fix)

    def c(self, code, text):
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def pause(self, s=0.25):
        if self.fast:
            return
        time.sleep(s * 2.6 if self.slow else s)

    def banner(self, target, show_art=True):
        width = shutil.get_terminal_size((100, 24)).columns
        art = BANNER_BIG if width >= 86 else BANNER_SMALL
        if show_art:
            blines = art.rstrip("\n").split("\n")
            bw = max(len(l) for l in blines)
            # white block letters, red outlines
            outline = set("╗╔╚╝═║")
            for bl in blines:
                buf = ""
                for ch in bl:
                    if ch == "█":
                        buf += self.c("97;1", ch)
                    elif ch in outline:
                        buf += self.c("91", ch)
                    else:
                        buf += ch
                print(buf)
            # a few clean red blood droplets under the letters
            drops = {3: 2, 11: 1, 18: 2, 25: 1, 33: 2, 39: 1}
            for row in range(1, max(drops.values()) + 1):
                line = [" "] * bw
                for col, L in drops.items():
                    if col < bw:
                        line[col] = "│" if row < L else ("o" if row == L else " ")
                print(self.c("91", "".join(line).rstrip()))
            sub = "secure scan · site web · by Taskins_2.0"
            pad = max(0, (bw - len(sub)) // 2)
            print(" " * pad + self.c("91", "secure scan · site web") + self.c("90", " · by Taskins_2.0"))
        print(self.c("90", "     scan only sites you own or are authorized to test"))
        print(self.c("90", "     " + "─" * 52))
        print(self.c("96", f"   [*] passive engine v{VERSION} · zero dependencies · python3"))
        print(self.c("91", "   [!] we find the holes before hackers do"))
        print(self.c("93", "   [!] authorized targets only — scan what you own\n"))
        print(self.c("97;1", f"[>] target: {target}"))
        print(self.c("90", f"[>] started: {dt.datetime.now():%Y-%m-%d %H:%M:%S}\n"))
        sys.stdout.flush()
        self.pause(0.9)   # hold on the SSCAN banner before the scan starts

    def section(self, name):
        self.pause(0.35)
        print(self.c("96;1", f"\n── {name} " + "─" * max(4, 50 - len(name))))

    def step(self, text):
        self.pause(0.15)
        print(self.c("90", f"[*] {text}"))

    def ok(self, title, detail=""):
        self._log("ok", title, detail, "")

    def info(self, title, detail=""):
        self._log("info", title, detail, "")

    def warn(self, title, detail="", fix=""):
        self._log("warn", title, detail, fix)

    def crit(self, title, detail="", fix=""):
        self._log("crit", title, detail, fix)

    def _log(self, level, title, detail, fix):
        self.pause(0.2)
        tag, col = {"ok": ("[+]", "92"), "info": ("[i]", "94"),
                    "warn": ("[~]", "93"), "crit": ("[!]", "91")}[level]
        line = f"{tag} {title}"
        if detail:
            line += self.c("90", f"  ({detail})")
        print(self.c(col, tag) + line[len(tag):] if self.color else line)
        if fix:
            if LOCK_FIX:
                print(self.c("93", "    \U0001f512 fix locked — unlock the solution with SSCAN"))
            else:
                print(self.c("90", f"    fix: {fix}"))
        self.findings.append({"level": level, "title": title, "detail": detail, "fix": fix})

# --------------------------------------------------------------------- helpers

def normalize(target):
    """Return (host, https_port)."""
    target = target.strip()
    if "://" not in target:
        target = "https://" + target
    p = urllib.parse.urlparse(target)
    if not p.hostname:
        raise ValueError("not a valid domain or URL")
    return p.hostname.lower().rstrip("."), p.port or 443


def base(host, port, scheme="https"):
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{host}" + ("" if port == default else f":{port}")


INSECURE = False  # --insecure: lab use only, accept self-signed certificates
LOCK_FIX = False  # --lock-fix: hide the "fix:" hints in the live output (free web scan); kept in the JSON report for the admin


def is_public_domain(host):
    if host == "localhost" or host.endswith(".local") or "." not in host:
        return False
    try:
        import ipaddress
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return True


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url, follow=True):
    """Return (status, headers, body_text, final_url) or raise."""
    handlers = [] if follow else [NoRedirect()]
    if INSECURE:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        resp = opener.open(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as e:  # 3xx without follow, 4xx, 5xx
        return e.code, e.headers, "", url
    body = resp.read(400_000).decode("utf-8", "replace")
    return resp.status, resp.headers, body, resp.geturl()


def doh(name, rtype):
    """DNS over HTTPS (Cloudflare JSON API). Returns list of answer strings, or None on error."""
    url = "https://cloudflare-dns.com/dns-query?" + urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            data = json.loads(r.read().decode())
    except Exception:
        return None
    return [a.get("data", "").strip('"').replace('" "', "") for a in data.get("Answer", [])]

# --------------------------------------------------------------------- checks

def check_dns(host, port, out):
    out.section("DNS")
    out.step("resolving addresses")
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        out.crit("domain does not resolve", str(e))
        return False
    ips = sorted({i[4][0] for i in infos})
    out.info("addresses", ", ".join(ips[:4]) + (" …" if len(ips) > 4 else ""))
    return True


def check_tls(host, port, out):
    out.section("HTTPS / TLS")
    out.step(f"TLS handshake on port {port}")
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                version, cert = s.version(), s.getpeercert()
    except ssl.SSLCertVerificationError as e:
        out.crit("certificate is not trusted", e.verify_message,
                 "install a valid certificate (e.g. Let's Encrypt) for this exact domain")
        if not INSECURE:
            return
        ctx = ssl._create_unverified_context()
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                version, cert = s.version(), {}
    except (OSError, ssl.SSLError) as e:
        out.crit("HTTPS not reachable", str(e), f"enable HTTPS on port {port}")
        return
    if version in ("TLSv1.3",):
        out.ok(f"{version} in use")
    elif version == "TLSv1.2":
        out.ok(f"{version} in use", "fine; TLS 1.3 is better")
    else:
        out.crit(f"outdated protocol {version}", fix="disable TLS 1.0/1.1, enable TLS 1.2+")
    if not cert:
        return
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    exp = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
    days = (exp - dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)).days
    who = issuer.get("organizationName", issuer.get("commonName", "?"))
    if days < 0:
        out.crit("certificate expired", f"issuer {who}", "renew the certificate now")
    elif days < 14:
        out.warn(f"certificate expires in {days} days", f"issuer {who}", "check automatic renewal")
    else:
        out.ok(f"certificate valid for {days} more days", f"issuer {who}")


def check_redirect(host, http_port, out):
    out.section("HTTP → HTTPS")
    out.step("requesting http://")
    try:
        status, headers, _, _ = fetch(base(host, http_port, "http") + "/", follow=False)
    except Exception as e:
        out.info("plain HTTP not reachable", type(e).__name__)
        return
    loc = headers.get("Location", "") if headers else ""
    if status in (301, 302, 307, 308) and loc.startswith("https://"):
        out.ok("HTTP redirects to HTTPS", f"{status}")
    else:
        out.crit("site also served over plain HTTP", f"status {status}",
                 "redirect every http:// request to https://")


def check_headers(host, port, out):
    out.section("SECURITY HEADERS")
    out.step("GET https:// (following redirects)")
    try:
        status, h, body, final = fetch(base(host, port) + "/")
    except Exception as e:
        out.crit("homepage could not be loaded", str(e))
        return None, None
    out.info("homepage", f"status {status} at {final}")
    get = lambda k: (h.get(k) or "").strip()

    hsts = get("Strict-Transport-Security")
    m = re.search(r"max-age=(\d+)", hsts)
    if not hsts:
        out.warn("HSTS missing", fix="add Strict-Transport-Security: max-age=31536000")
    elif m and int(m.group(1)) < 15552000:
        out.warn("HSTS max-age is short", hsts, "use at least 6 months (15552000)")
    else:
        out.ok("HSTS enabled", hsts[:60])

    csp, csp_ro = get("Content-Security-Policy"), get("Content-Security-Policy-Report-Only")
    if csp:
        out.ok("Content-Security-Policy enforced")
        if "'unsafe-inline'" in csp and "script-src" in csp:
            out.warn("CSP allows inline scripts", fix="move to nonces or hashes")
    elif csp_ro:
        out.warn("CSP only in report-only mode", fix="switch Content-Security-Policy-Report-Only to enforced")
    else:
        out.warn("Content-Security-Policy missing", fix="start with a CSP in report-only mode, then enforce it")

    if get("X-Frame-Options") or "frame-ancestors" in csp:
        out.ok("clickjacking protection present")
    else:
        out.warn("no clickjacking protection", fix="add X-Frame-Options: DENY or CSP frame-ancestors 'none'")

    if get("X-Content-Type-Options").lower() == "nosniff":
        out.ok("X-Content-Type-Options: nosniff")
    else:
        out.warn("X-Content-Type-Options missing", fix="add X-Content-Type-Options: nosniff")

    if get("Referrer-Policy"):
        out.ok("Referrer-Policy set", get("Referrer-Policy"))
    else:
        out.warn("Referrer-Policy missing", fix="add Referrer-Policy: strict-origin-when-cross-origin")

    server, powered = get("Server"), get("X-Powered-By")
    if powered or re.search(r"/\d", server):
        out.warn("server reveals software versions", f"{server} {powered}".strip(),
                 "hide version numbers in Server / X-Powered-By")
    return h, body


def check_cdn(host, headers, out):
    out.section("CDN / ORIGIN SHIELD")
    found = set()
    # 1) response headers (fast, but many CDNs hide their markers)
    if headers is not None:
        joined = " ".join(f"{k}:{v}" for k, v in headers.items()).lower()
        hdr_sig = {
            "Cloudflare": ["cf-ray", "server:cloudflare", "cf-cache-status"],
            "Fastly": ["x-served-by", "x-fastly", "fastly-", "x-timer", "via:1.1 varnish"],
            "Akamai": ["x-akamai", "server:akamaighost", "akamai-", "x-akamai-transformed"],
            "CloudFront": ["x-amz-cf-id", "via:cloudfront", "x-cache:cloudfront"],
            "Sucuri": ["x-sucuri-id", "server:sucuri"],
            "Vercel": ["x-vercel-id"],
            "Imperva/Incapsula": ["x-iinfo", "incap_ses", "visid_incap"],
            "Azure CDN": ["x-azure-ref", "x-ec-"],
            "Varnish cache": ["x-varnish"],
        }
        for n, sigs in hdr_sig.items():
            if any(s in joined for s in sigs):
                found.add(n)
    # 2) DNS CNAME chain (reliable: the web host points at the CDN's network)
    cdn_dom = {"fastly.net": "Fastly", "fastlylb.net": "Fastly", "cloudflare": "Cloudflare",
               "akamai": "Akamai", "akamaiedge.net": "Akamai", "akamaized.net": "Akamai",
               "edgekey.net": "Akamai", "edgesuite.net": "Akamai", "cloudfront.net": "CloudFront",
               "azureedge.net": "Azure CDN", "azurefd.net": "Azure Front Door",
               "edgecastcdn.net": "Edgecast", "llnwd.net": "Limelight", "cdn77": "CDN77",
               "stackpathdns": "StackPath", "incapdns.net": "Imperva/Incapsula",
               "sucuri.net": "Sucuri", "keycdn": "KeyCDN", "b-cdn.net": "BunnyCDN", "gcdn.co": "G-Core"}
    names = {host} if host.startswith("www.") else {host, "www." + host}
    answers = []
    for h in names:
        for rtype in ("A", "CNAME"):
            answers += (doh(h, rtype) or [])
    aj = " ".join(answers).lower()
    for dom, name in cdn_dom.items():
        if dom in aj:
            found.add(name)
    if found:
        out.ok("traffic passes through a CDN / WAF", ", ".join(sorted(found)))
        out.info("tip: make sure the origin server only accepts traffic from the CDN",
                 "otherwise attackers can bypass it via the server IP")
    else:
        out.warn("no CDN / web firewall detected",
                 "verify manually: a few CDNs hide every marker",
                 fix="consider a CDN with WAF (e.g. Cloudflare) in front of the site")


def check_cookies(headers, out):
    if headers is None:
        return
    out.section("COOKIES")
    cookies = headers.get_all("Set-Cookie") or []
    if not cookies:
        out.ok("no cookies set on the homepage")
        return
    for c in cookies[:10]:
        name = c.split("=", 1)[0]
        low = c.lower()
        missing = [f for f in ("secure", "httponly", "samesite") if f not in low]
        if missing:
            out.warn(f"cookie '{name}' lacks {', '.join(missing)}",
                     fix="set Secure; HttpOnly; SameSite=Lax on session cookies")
        else:
            out.ok(f"cookie '{name}' has secure flags")
    out.info(f"{len(cookies)} cookie(s) set before any consent",
             "check your cookie banner if any are for analytics or ads")


def check_software(headers, body, out):
    if body is None:
        return
    out.section("SOFTWARE FINGERPRINT")
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
    if gen:
        out.warn("CMS version published in page", gen.group(1),
                 "remove the generator meta tag and keep the CMS updated")
    elif "wp-content" in body or "wp-includes" in body:
        out.info("WordPress detected", "keep core, theme and plugins updated")
    else:
        out.ok("no CMS version exposed in the homepage")


def check_email(host, out):
    out.section("EMAIL SPOOFING")
    if not is_public_domain(host):
        out.info("email checks skipped", "not a public domain")
        return
    out.step("DNS-over-HTTPS lookups: MX, SPF, DMARC")
    mx, txt, dmarc = doh(host, "MX"), doh(host, "TXT"), doh(f"_dmarc.{host}", "TXT")
    if mx is None or txt is None or dmarc is None:
        out.info("DNS lookups failed", "network blocks DNS-over-HTTPS; email checks skipped")
        return
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    dm = [t for t in dmarc if t.lower().startswith("v=dmarc1")]
    out.info("mail servers", ", ".join(mx) if mx else "none (domain receives no email)")

    if not spf:
        out.warn("no SPF record", "email hygiene — matters only if this domain sends email",
                 fix="add TXT @ \"v=spf1 -all\" if the domain sends no email")
    elif len(spf) > 1:
        out.warn("multiple SPF records", fix="merge them into one TXT record")
    elif spf[0].rstrip().endswith("+all"):
        out.warn("SPF allows everyone (+all)", spf[0], "use -all or ~all")
    else:
        out.ok("SPF present", spf[0][:70])

    if not dm:
        out.warn("no DMARC record", "email hygiene — anyone could spoof email from this domain if it sends mail",
                 fix="add TXT _dmarc \"v=DMARC1; p=reject\" (or p=quarantine)")
        return
    pol = re.search(r"\bp=(\w+)", dm[0])
    pol = pol.group(1).lower() if pol else "?"
    if pol == "reject":
        out.ok("DMARC enforced (p=reject)")
    elif pol == "quarantine":
        out.ok("DMARC enforced (p=quarantine)")
    else:
        out.warn(f"DMARC in monitoring mode (p={pol})", dm[0][:70],
                 "move to p=quarantine, then p=reject")


def check_security_txt(host, port, out):
    out.section("DISCLOSURE")
    try:
        status, _, body, _ = fetch(base(host, port) + "/.well-known/security.txt")
    except Exception:
        status, body = 0, ""
    if status == 200 and "contact:" in body.lower():
        out.ok("security.txt published")
    else:
        out.info("no security.txt", "lets researchers report bugs to you: securitytxt.org")

# --------------------------------------------------------------------- summary

def summary(out, host, started):
    crit = sum(f["level"] == "crit" for f in out.findings)
    warn = sum(f["level"] == "warn" for f in out.findings)
    ok = sum(f["level"] == "ok" for f in out.findings)
    # criticals (broken TLS, plain HTTP, unreachable) weigh heavily; "to improve" items are
    # capped so a basically-solid site with several minor hardening gaps can't be dragged to 0.
    score = max(0, min(100, round(100 - crit * 22 - min(warn, 10) * 4)))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    col = {"A": "92", "B": "92", "C": "93", "D": "91", "F": "91"}[grade]
    out.pause(0.4)
    print(out.c("96;1", "\n══ RESULT " + "═" * 44))
    print(out.c(col + ";1", f"   grade {grade}   score {score}/100"))
    print(f"   {out.c('91', str(crit) + ' critical')}  ·  {out.c('93', str(warn) + ' to improve')}  ·  {out.c('92', str(ok) + ' passed')}")
    print(out.c("90", f"   {host} scanned in {time.time() - started:.1f}s"))
    # legend: how to read the symbols and the grade
    print(out.c("96;1", "\n── HOW TO READ THIS " + "─" * 34))
    print("   " + out.c("91", "[!] critical") + "  " + out.c("90", "— serious, fix now"))
    print("   " + out.c("93", "[~] to improve") + "  " + out.c("90", "— not urgent, but should be fixed"))
    print("   " + out.c("92", "[+] ok") + "  " + out.c("90", "— this one is fine"))
    print("   " + out.c("94", "[i] info") + "  " + out.c("90", "— just a note"))
    print("   " + out.c("90", "grade: ") + out.c("92", "A") + out.c("90", " safest  →  ") + out.c("91", "F") + out.c("90", " most exposed   ·   score 0–100"))
    print(out.c("96", "\n   Want this checked every month, with fixes done for you?"))
    print(out.c("96", "   → sscan monitoring: [YOUR WEBSITE]\n"))
    return {"target": host, "grade": grade, "score": score, "version": VERSION,
            "scanned_at": dt.datetime.now(dt.timezone.utc).replace(tzinfo=None).isoformat() + "Z", "findings": out.findings}

# --------------------------------------------------------------------- menu

LOGO = [
    "        ,-=======-.",
    "       /  ::   ::  \\",
    "      |   (  o  )   |   ",
    "       \\   '---'   /",
    "        `-._____.-'",
]

MENU = [
    ("sec", "— SCAN —"),
    ("1",  "Full website security scan"),
    ("2",  "Quick TLS / certificate check"),
    ("sec", "— HEADERS & DNS —"),
    ("3",  "Security headers audit"),
    ("4",  "Email spoofing check (SPF / DMARC)"),
    ("sec", "— REPORT —"),
    ("5",  "Generate HTML report (before / after)"),
    ("sec", "— MONITOR —"),
    ("6",  "Add site to monthly watch"),
    ("sec", "— SYSTEM —"),
    ("99", "Exit"),
]

def print_menu(out):
    C1, C2, INNER = 8, 49, 60
    c = out.c
    print(c("91", "\n".join(BANNER_BIG.rstrip("\n").split("\n"))))
    print("   " + c("97;1", "scan · website security · breach mode") + "\n")
    # info box
    print(c("96", "┌" + "─"*26 + "[ SSCAN ]" + "─"*25 + "┐"))
    def info(label, val):
        seg1 = f" {label:<9}: "
        pad = INNER - len(seg1) - len(val)
        print(c("96", "│") + c("96", seg1) + c("97", val + " "*max(pad,0)) + c("96", "│"))
    info("Version", f"v{VERSION}  ·  passive engine  ·  python3")
    info("Site", "https://sscan.dev")
    info("GitHub", "https://github.com/Sscandev/sscan")
    print(c("96", "└" + "─"*INNER + "┘"))
    # menu title + table
    print("\n" + " "*((INNER-18)//2) + c("96;1", "— SSCAN MAIN MENU —") + "\n")
    print(c("96", "╔" + "═"*C1 + "╦" + "═"*C2 + "╗"))
    print(c("96", "║") + c("91;1", f"{'No.':^{C1}}") + c("96", "║") + c("91;1", f" {'Module':<{C2-1}}") + c("96", "║"))
    print(c("96", "╠" + "═"*C1 + "╬" + "═"*C2 + "╣"))
    for kind, text in MENU:
        if kind == "sec":
            print(c("96", "║") + " "*C1 + c("96", "║") + c("96", f" {text:<{C2-1}}") + c("96", "║"))
        else:
            print(c("96", "║") + c("93;1", f"{kind:^{C1}}") + c("96", "║") + c("97", f" {text:<{C2-1}}") + c("96", "║"))
    print(c("96", "╚" + "═"*C1 + "╩" + "═"*C2 + "╝"))
    print(c("93", "   [!] authorized targets only — scan what you own\n"))
    print(c("96", "┌─[") + c("91;1", "SSCAN@breach") + c("96", "]─[~]"))
    print(c("96", "└─") + c("91;1", "$ "), end="", flush=True)


def ask_domain(out, tries=3):
    """Accept only a valid, existing domain written with www. — otherwise reject and ask again."""
    for _ in range(tries):
        try:
            raw = input(out.c("97", "    target domain > ")).strip()
        except (EOFError, KeyboardInterrupt):
            return None
        if not raw:
            return None
        try:
            host, port = normalize(raw)
        except ValueError as e:
            print(out.c("91", f"    [!] {e}"))
            continue
        if not host.startswith("www."):
            print(out.c("91", "    [!] enter the domain with www. (e.g. www.example.com)"))
            continue
        try:
            socket.getaddrinfo(host, None)
        except socket.gaierror:
            print(out.c("91", "    [!] domain not found or not reachable \u2014 check the spelling"))
            continue
        return host, port
    print(out.c("90", "    too many invalid attempts.\n"))
    return None


def run_checks(host, port, http_port, out, mode="full", show_art=True):
    started = time.time()
    out.banner(host if port == 443 else f"{host}:{port}", show_art=show_art)
    if INSECURE:
        print(out.c("93", "[~] --insecure: certificate errors are reported but the scan continues (lab mode)"))
    try:
        if mode == "email":
            check_email(host, out)
        elif check_dns(host, port, out):
            if mode in ("full", "tls"):
                check_tls(host, port, out)
            if mode == "full":
                check_redirect(host, http_port, out)
            if mode in ("full", "headers"):
                headers, body = check_headers(host, port, out)
                check_cdn(host, headers, out)
                check_cookies(headers, out)
                check_software(headers, body, out)
                check_security_txt(host, port, out)
            if mode == "full":
                check_email(host, out)
    except KeyboardInterrupt:
        print(out.c("93", "\n[~] scan interrupted"))
    return summary(out, host, started)


def menu_loop(http_port):
    while True:
        out = Out(color=True)
        print_menu(out)
        try:
            choice = input().strip()
        except (EOFError, KeyboardInterrupt):
            print("\n" + out.c("90", "bye.")); return
        if choice in ("99", "0", "q", "exit", "quit"):
            print(out.c("90", "   bye.\n")); return
        modes = {"1": "full", "2": "tls", "3": "headers", "4": "email"}
        if choice in modes:
            run = Out(color=True)
            res = ask_domain(run)
            if res:
                run_checks(res[0], res[1], http_port, run, mode=modes[choice])
        elif choice == "5":
            print(out.c("96", "\n   Generate an HTML before/after report:"))
            print(out.c("97", "   python3 report.py before.json after.json -o report.html --client \"Name\"\n"))
        elif choice == "6":
            print(out.c("93", "\n   Monthly monitoring is part of the SSCAN service (coming to the tool soon).\n"))
        else:
            print(out.c("91", "\n   [!] invalid choice\n"))
        try:
            input(out.c("90", "   press Enter to return to the menu..."))
        except (EOFError, KeyboardInterrupt):
            return

def intro_animation():
    """Pinned intro: SSCAN stays top-left, a coronavirus beside it explodes and
    re-assembles, then the terminal scrolls BELOW a fixed SSCAN+virus header."""
    import time, math, random, atexit, threading
    if not sys.stdout.isatty():
        return
    try:
        size = shutil.get_terminal_size((80, 24))
    except Exception:
        return
    tcols, trows = size.columns, size.lines
    virus = [
        "   o   o   o   ", "    \\  |  /    ", " o-.-=====-.-o ",
        "    /#####\\    ", " .-|#######|-. ", " o=|#######|=o ",
        " '-|#######|-' ", "    \\#####/    ", " o-'-=====-'-o ",
        "    /  |  \\    ", "   o   o   o   ",
    ]
    vh = len(virus); vw = max(len(l) for l in virus)
    virus = [l.ljust(vw) for l in virus]
    big = [l for l in BANNER_BIG.split("\n")]
    while big and big[-1].strip() == "": big.pop()
    small = [l for l in BANNER_SMALL.split("\n")]
    while small and small[-1].strip() == "": small.pop()
    if tcols >= max(len(l) for l in big) + vw + 4:
        banner = [l.ljust(max(len(x) for x in big)) for l in big]
    elif tcols >= max(len(l) for l in small) + vw + 4:
        banner = [l.ljust(max(len(x) for x in small)) for l in small]
    else:
        return
    bw = max(len(l) for l in banner)
    headerH = max(len(banner), vh)
    if trows < headerH + 5:
        return
    by = (headerH - len(banner)) // 2
    vx = bw + 4; vy = (headerH - vh) // 2
    cells = [(vx + c, vy + r, ch) for r, l in enumerate(virus) for c, ch in enumerate(l) if ch != " "]
    def code(ch): return "93" if ch in "o=\\/|.'-" else "91"
    parts = [{"hx": x, "hy": y, "x": float(x), "y": float(y), "ch": ch, "vx": 0.0, "vy": 0.0, "life": 1.0,
              "col": code(ch)} for (x, y, ch) in cells]
    arows = min(trows - 1, headerH + 3)
    def banner_cells(buf):
        for i, l in enumerate(banner):
            for j, ch in enumerate(l):
                if ch != " ": buf[(j, by + i)] = (ch, "97;1")
    def paint(buf):
        out = ["\x1b[H"]
        for y in range(arows):
            line = []
            for x in range(tcols):
                cell = buf.get((x, y))
                line.append(f"\x1b[{cell[1]}m{cell[0]}\x1b[0m" if cell else " ")
            out.append("".join(line).rstrip())
        sys.stdout.write("\n".join(out)); sys.stdout.flush()
    sys.stdout.write("\x1b[2J\x1b[?25l")
    try:
        for t in range(10):
            buf = {}; banner_cells(buf); pu = 1 + 0.08 * math.sin(t / 2)
            vcx = vx + vw / 2; vcy = vy + vh / 2
            for p in parts:
                buf[(int(round(vcx + (p["hx"] - vcx) * pu)), int(round(vcy + (p["hy"] - vcy) * pu)))] = (p["ch"], p["col"])
            paint(buf); time.sleep(0.06)
        vcx = vx + vw / 2; vcy = vy + vh / 2
        for p in parts:
            ang = math.atan2(p["hy"] - vcy, (p["hx"] - vcx) + 0.001); dist = math.hypot(p["hx"] - vcx, p["hy"] - vcy) + 0.5
            sp = random.uniform(1.0, 2.0) + dist * 0.15
            p["vx"] = math.cos(ang) * sp; p["vy"] = math.sin(ang) * sp * 0.6
        spark = ["93", "93", "91", "90"]
        for t in range(14):
            buf = {}; banner_cells(buf)
            for p in parts:
                p["x"] += p["vx"]; p["y"] += p["vy"]; p["vx"] *= 0.92; p["vy"] *= 0.92; p["life"] = max(0.25, p["life"] - 0.03)
                buf[(int(round(p["x"])), int(round(p["y"])))] = (p["ch"], spark[min(3, int((1 - p["life"]) * 4))])
            paint(buf); time.sleep(0.045)
        for t in range(16):
            buf = {}; banner_cells(buf)
            for p in parts:
                p["x"] += (p["hx"] - p["x"]) * 0.28; p["y"] += (p["hy"] - p["y"]) * 0.28; p["life"] = min(1.0, p["life"] + 0.06)
                buf[(int(round(p["x"])), int(round(p["y"])))] = (p["ch"], p["col"] if t > 5 else spark[1])
            paint(buf); time.sleep(0.045)
        time.sleep(0.3)
    except Exception:
        pass
    # leave a fixed header, scroll region below it
    try:
        sys.stdout.write("\x1b[2J\x1b[H")
        for i, l in enumerate(banner):
            sys.stdout.write(f"\x1b[{by + i + 1};1H\x1b[97;1m{l}\x1b[0m")
        for (x, y, ch) in cells:
            sys.stdout.write(f"\x1b[{y + 1};{x + 1}H\x1b[{code(ch)}m{ch}\x1b[0m")
        btop = headerH + 2
        sys.stdout.write(f"\x1b[{btop};{trows}r\x1b[{btop};1H\x1b[?25h")
        sys.stdout.flush()
        atexit.register(lambda: (sys.stdout.write("\x1b[r\x1b[?25h\n"), sys.stdout.flush()))
        _stop = threading.Event()
        def _animate():
            fr = 0
            while not _stop.wait(0.22):
                try:
                    out = ["\x1b[s"]
                    for (x, y, ch) in cells:
                        if ch == "o":
                            c2 = "oO*o"[(fr + x + y) % 4]
                            col = "93" if (fr + x) % 2 == 0 else "91"
                        else:
                            c2 = ch; col = code(ch)
                        out.append(f"\x1b[{y + 1};{x + 1}H\x1b[{col}m{c2}\x1b[0m")
                    out.append("\x1b[u")
                    sys.stdout.write("".join(out)); sys.stdout.flush()
                except Exception:
                    return
                fr += 1
        threading.Thread(target=_animate, daemon=True).start()
        atexit.register(_stop.set)
    except Exception:
        sys.stdout.write("\x1b[?25h")


def prompt_scan(http_port, intro=True):
    """Ask for the domain first, show "Scanning...", THEN play the intro and scan."""
    import time
    out = Out(color=True)
    print(out.c("96", "\n┌─[ target ]"))
    print(out.c("96", "└─") + out.c("91;1", "$ ") + out.c("90", "enter the website you own or are authorized to scan"))
    res = ask_domain(out)
    if not res:
        print(out.c("90", "   nothing to scan. bye.\n"))
        return
    host = res[0] if res[1] == 443 else f"{res[0]}:{res[1]}"
    print()
    for _ in range(3):
        sys.stdout.write(out.c("96", f"\r   [*] scanning {host} ") + out.c("93", "." * (_ + 1) + " " * (3 - _)))
        sys.stdout.flush(); time.sleep(0.4)
    print()
    if intro:
        intro_animation()
    run_checks(res[0], res[1], http_port, Out(color=True), mode="full", show_art=False)


# --------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="SSCAN passive website security scanner")
    ap.add_argument("target", nargs="?", help="domain or URL you own or are authorized to test, e.g. example.com")
    ap.add_argument("--menu", action="store_true", help="open the interactive menu interface")
    ap.add_argument("--no-intro", action="store_true", help="skip the startup animation")
    ap.add_argument("--show-menu", action="store_true", help="print the menu screen once and exit (for demos)")
    ap.add_argument("--fast", action="store_true", help="no live-typing delays")
    ap.add_argument("--slow", action="store_true", help="slower, dramatic pacing (used by the live web scan so the SSCAN banner shows)")
    ap.add_argument("--no-color", action="store_true", help="plain text output")
    ap.add_argument("--json", metavar="FILE", help="also save the report as JSON")
    ap.add_argument("--http-port", type=int, default=80, help="port for the plain-HTTP redirect check (default 80)")
    ap.add_argument("--force-color", action="store_true", help="keep colors even when output is not a terminal (used by the web app)")
    ap.add_argument("--lock-fix", action="store_true", help="hide the fix hints in the output (used by the free web scan; fixes stay in the --json report)")
    ap.add_argument("--insecure", action="store_true",
                    help="lab use only: keep scanning when the certificate is self-signed")
    args = ap.parse_args()

    if os.name == "nt":
        os.system("")  # enable ANSI colors in the Windows terminal
    global INSECURE, LOCK_FIX
    INSECURE = args.insecure
    LOCK_FIX = args.lock_fix

    if args.show_menu:
        print_menu(Out(color=not args.no_color and (args.force_color or sys.stdout.isatty())))
        print()
        return
    if args.menu:
        return menu_loop(args.http_port)
    if not args.target:
        return prompt_scan(args.http_port, intro=not args.no_intro and not args.no_color)

    color = not args.no_color and (args.force_color or sys.stdout.isatty())
    out = Out(color=color, fast=args.fast, slow=args.slow)
    try:
        host, port = normalize(args.target)
    except ValueError as e:
        sys.exit(f"error: {e}")
    report = run_checks(host, port, args.http_port, out, mode="full")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(out.c("90", f"   report saved to {args.json}\n"))


if __name__ == "__main__":
    main()
