# SSCAN

**Passive website security scanner — zero dependencies, pure Python 3.**

SSCAN checks what anyone on the internet can already see about a website and turns it into a clear, graded report: HTTPS and certificate health, security headers, cookie flags, email-spoofing protection (SPF / DKIM / DMARC), mixed content, and software fingerprints.

It is **passive**: it only reads public information, like a browser or a mail server would. It does not attack, exploit, brute-force, or scan ports.

![SSCAN banner](docs/banner.png)

> ⚠️ **Scan only websites you own or are authorized to test.** SSCAN is a defensive tool for checking your own sites and those you have written permission to assess.

---

## Features

- 🔒 **HTTPS & TLS** — valid certificate, expiry, protocol version, HTTP → HTTPS redirect
- 🛡️ **Security headers** — HSTS, Content-Security-Policy, X-Frame-Options, Referrer-Policy and more
- 🍪 **Cookies** — `Secure`, `HttpOnly`, `SameSite` flags
- 📧 **Email spoofing** — SPF, DKIM and DMARC records on the domain
- 🔀 **Mixed content** — HTTP resources loaded on an HTTPS page
- 🧭 **Fingerprint** — server and technology hints exposed in public responses
- 🏅 **Grade A–F** — one headline score, with the details behind it

No API keys. No installs. No external packages — just the Python 3 standard library.

## Quick start

```bash
# clone and run — that's it
git clone https://github.com/Sscandev/sscan.git
cd sscan
python3 sscan.py example.com
```

More ways to run:

```bash
python3 sscan.py example.com --fast          # quicker, fewer checks
python3 sscan.py example.com --no-color      # plain output (logs, CI)
python3 sscan.py example.com --json out.json # machine-readable report
python3 sscan.py --menu                      # interactive menu
```

Requires **Python 3.8+**. Works on Linux, macOS and Windows.

## Why passive?

A passive scan is safe to run and legal to point at your own sites: it only requests public pages and DNS records, exactly like a normal visitor. That makes SSCAN a good first health check before you harden a site — and it never touches anything you aren't allowed to.

## Hosted version — monitoring & reports

SSCAN is the open-source engine. If you want **continuous monitoring, scheduled re-scans, shareable reports, and alerts** without running anything yourself, the hosted service lives at:

👉 **[sscan.dev](https://sscan.dev)**

The CLI here is free and always will be. The hosted platform is a separate, commercial product.

## Contributing

Issues and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Found a security issue? See [SECURITY.md](SECURITY.md).

## License

SSCAN is licensed under the **GNU Affero General Public License v3.0** (AGPL-3.0). See [LICENSE](LICENSE).

In short: you are free to use, study, modify and share it. If you run a **modified** version as a network service, you must make your source available under the same license. The name **SSCAN** and the **sscan.dev** service are not covered by the code license.
