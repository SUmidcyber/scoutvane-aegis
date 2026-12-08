#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Aegis - passive resilience pre-check for a domain.

Estimates how exposed a domain is to DDoS / traffic spikes using only public
data (DNS, Certificate Transparency) and ordinary visitor-level HTTPS requests.
No attack traffic, no exploitation, no firewall evasion.

Usage:
    python aegis_check.py example.com              # English report (default)
    python aegis_check.py --lang tr example.com    # Turkish report

Run it only against domains you own or are authorized to test.
"""
import sys
import ssl
import socket
import argparse
import subprocess

import certifi
import httpx
import dns.resolver

UA = "Aegis-Resilience-Check/0.1 (passive; authorized use only)"
TIMEOUT = 8.0

# Vendor detection from response headers. Matched as lowercase "key: value" lines.
CDN_FINGERPRINTS = {
    "cloudflare": ["cf-ray", "cf-cache-status", "server: cloudflare"],
    "akamai": ["x-akamai", "akamaighost", "server: akamaighost"],
    "fastly": ["x-served-by", "x-fastly", "fastly"],
    "amazon cloudfront": ["x-amz-cf-id", "via: 1.1 .*cloudfront", "cloudfront"],
    "google": ["via: 1.1 google", "x-goog"],
    "sucuri": ["x-sucuri-id", "sucuri"],
    "imperva/incapsula": ["x-iinfo", "incap_ses", "visid_incap"],
    "azure front door": ["x-azure-ref", "x-fd-"],
    "bunny": ["bunnycdn", "server: bunnycdn"],
}
WAF_FINGERPRINTS = {
    "cloudflare waf": ["cf-ray"],
    "sucuri waf": ["x-sucuri"],
    "imperva waf": ["x-iinfo"],
    "akamai waf": ["akamaighost"],
}

# --- localization -----------------------------------------------------------
SEV_RANK = {"crit": 0, "high": 1, "med": 2, "low": 3}
LAYER = {
    "en": {"dns": "DNS", "protection": "Protection", "origin": "Origin", "transport": "Transport"},
    "tr": {"dns": "DNS", "protection": "Koruma", "origin": "Origin", "transport": "Aktarim"},
}
SEV = {
    "en": {"crit": "CRIT", "high": "HIGH", "med": "MED", "low": "LOW"},
    "tr": {"crit": "KRITIK", "high": "YUKSEK", "med": "ORTA", "low": "DUSUK"},
}
# finding text: key -> {lang: (impact, fix)}; {n}/{ver} filled at render time
FTEXT = {
    "dns_single_provider": {
        "en": ("Single DNS provider: if it fails, the domain becomes unreachable.",
               "Add at least one more independent DNS provider (secondary DNS)."),
        "tr": ("Tek DNS saglayicisi: saglayici cökerse alan adi erisilemez olur.",
               "En az iki farkli DNS saglayicisi (ikincil DNS) ekleyin.")},
    "dns_no_dnssec": {
        "en": ("No DNSSEC: DNS answers can be spoofed (cache poisoning).",
               "Enable DNSSEC at your domain provider."),
        "tr": ("DNSSEC yok: DNS yaniti sahtelenebilir (cache poisoning).",
               "Alan adi saglayicinizda DNSSEC'i acin.")},
    "dns_no_caa": {
        "en": ("No CAA record: unauthorized certificate issuance is not limited.",
               "Add a CAA record (which CAs may issue certificates)."),
        "tr": ("CAA kaydi yok: yetkisiz sertifika uretimini sinirlamaz.",
               "CAA kaydi ekleyin (hangi CA sertifika verebilir).")},
    "no_cdn": {
        "en": ("No CDN/DDoS protection visible: the server is a direct target.",
               "Put the server behind a CDN/DDoS shield and hide the origin IP."),
        "tr": ("Onunde CDN/DDoS korumasi gorunmuyor: sunucu dogrudan hedef.",
               "Cloudflare gibi bir CDN/DDoS korumasi arkasina alin, origin IP'yi gizleyin.")},
    "no_waf": {
        "en": ("No WAF signature: application-layer (L7) attacks may get through.",
               "Enable a WAF (e.g. your CDN's WAF)."),
        "tr": ("WAF izi yok: uygulama katmani (L7) saldirilarina acik olabilir.",
               "Bir WAF etkinlestirin (orn. CDN'inizin WAF'i).")},
    "origin_leak": {
        "en": ("Found {n} host(s) NOT behind the CDN: an attacker can bypass it and hit them directly.",
               "Move these hosts behind the CDN or close them off; hide the real origin IP."),
        "tr": ("CDN arkasinda OLMAYAN {n} host bulundu: saldirgan CDN'i baypas edip dogrudan vurabilir.",
               "Bu hostlari da CDN arkasina alin ya da disa kapatin; gercek sunucu IP'sini gizleyin.")},
    "no_https_redirect": {
        "en": ("HTTP -> HTTPS redirect is unclear.",
               "Permanently (301) redirect all HTTP traffic to HTTPS."),
        "tr": ("HTTP -> HTTPS yonlendirmesi net degil.",
               "Tum HTTP trafigini HTTPS'e kalici (301) yonlendirin.")},
    "no_hsts": {
        "en": ("No HSTS.", "Add the Strict-Transport-Security header."),
        "tr": ("HSTS yok.", "Strict-Transport-Security basligi ekleyin.")},
    "no_modern_http": {
        "en": ("Modern HTTP (h2/h3) not detected: {ver}.",
               "Enable HTTP/2 or HTTP/3 (more resilient to many concurrent requests)."),
        "tr": ("Modern HTTP (h2/h3) tespit edilemedi: {ver}.",
               "HTTP/2 veya HTTP/3 acin (cok sayida es zamanli istege daha dayanikli).")},
}
MSG = {
    "en": {
        "title": "SCOUTVANE AEGIS - Resilience Pre-Check",
        "domain": "Domain", "method": "Method",
        "method_val": "PASSIVE + visitor-level (NO attack/flood)",
        "score": "RESILIENCE SCORE", "surface": "--- External surface ---",
        "a_records": "A records", "dns_prov": "DNS provider(s)",
        "dnssec_on": "on", "dnssec_off": "OFF", "cdn": "CDN/protection",
        "not_visible": "NOT VISIBLE", "waf": "WAF", "none": "none",
        "http": "HTTP", "hsts_yes": "yes", "hsts_no": "no",
        "subdomains": "Subdomains", "subs_src": "(from certificate logs, passive)",
        "exposed": "!! Exposed host(s)", "origin_check": "origin check",
        "findings": "--- Findings (by severity) ---",
        "no_findings": "No significant weakness found.", "fix": "Fix",
        "note1": "Note: this is a PASSIVE estimate, not a guarantee. Run it only on your",
        "note2": "own or authorized domains. A real load test is separate and needs consent.",
        "scanning": "inspecting {d} (passive)...",
        "usage": "Usage: python aegis_check.py [--lang en|tr] <domain>   (your own/authorized domains only)",
        "crt_fail": "crt.sh unreachable",
    },
    "tr": {
        "title": "SCOUTVANE AEGIS - Dayaniklilik On Raporu",
        "domain": "Alan adi", "method": "Yontem",
        "method_val": "PASIF + ziyaretci duzeyi (saldiri/flood YOK)",
        "score": "DAYANIKLILIK SKORU", "surface": "--- Dis gorunum ---",
        "a_records": "A kayitlari", "dns_prov": "DNS saglayici(lar)",
        "dnssec_on": "acik", "dnssec_off": "KAPALI", "cdn": "CDN/koruma",
        "not_visible": "GORUNMUYOR", "waf": "WAF izi", "none": "yok",
        "http": "HTTP surumu", "hsts_yes": "var", "hsts_no": "yok",
        "subdomains": "Alt alan adi", "subs_src": "(sertifika kayitlarindan, pasif)",
        "exposed": "!! Acik host(lar)", "origin_check": "origin kontrolu",
        "findings": "--- Bulgular (onem sirasiyla) ---",
        "no_findings": "Belirgin bir zayiflik gorulmedi.", "fix": "Cozum",
        "note1": "Not: Bu PASIF bir on tahmindir, garanti degil. Yalnizca kendi/ yetkili",
        "note2": "alan adlarinizda calistirin. Gercek yuk testi ayri, yazili izinle yapilir.",
        "scanning": "{d} inceleniyor (pasif)...",
        "usage": "Kullanim: python aegis_check.py [--lang en|tr] <alan_adi>   (yalnizca kendi/yetkili)",
        "crt_fail": "crt.sh erisilemedi",
    },
}


def resolve_rr(name, rtype):
    try:
        answer = dns.resolver.resolve(name, rtype, lifetime=TIMEOUT)
        return [x.to_text() for x in answer]
    except Exception:
        return []


def dns_layer(domain):
    out = {"A": resolve_rr(domain, "A"), "AAAA": resolve_rr(domain, "AAAA")}
    ns = [n.rstrip(".").lower() for n in resolve_rr(domain, "NS")]
    out["NS"] = sorted(ns)
    # Count distinct providers by the registrable part of each nameserver.
    out["ns_providers"] = sorted({".".join(n.split(".")[-2:]) for n in ns})
    out["CAA"] = resolve_rr(domain, "CAA")
    out["dnssec"] = bool(resolve_rr(domain, "DNSKEY"))
    return out


def http_layer(domain):
    out = {"https_ok": False, "redirect": None, "cdn": [], "waf": [], "server": None,
           "hsts": False, "security_headers": [], "rate_limit_hints": [], "alt_svc": ""}
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True,
                          headers={"User-Agent": UA}) as c:
            r = c.get(f"https://{domain}")
            out["https_ok"] = True
            headers = {k.lower(): v for k, v in r.headers.items()}
            out["alt_svc"] = headers.get("alt-svc", "")
            out["server"] = headers.get("server")
            blob = "\n".join(f"{k}: {v.lower()}" for k, v in headers.items())
            out["cdn"] = [name for name, sig in CDN_FINGERPRINTS.items()
                          if any(s in blob for s in sig)]
            out["waf"] = [name for name, sig in WAF_FINGERPRINTS.items()
                          if any(s in blob for s in sig)]
            out["hsts"] = "strict-transport-security" in headers
            out["security_headers"] = [h for h in (
                "content-security-policy", "x-frame-options",
                "x-content-type-options", "referrer-policy") if h in headers]
            out["rate_limit_hints"] = [h for h in headers
                                       if "ratelimit" in h.replace("-", "") or h == "retry-after"]
    except Exception as e:
        out["https_error"] = str(e)[:120]

    # Does plain HTTP redirect to HTTPS?
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=False,
                          headers={"User-Agent": UA}) as c:
            r = c.get(f"http://{domain}")
            loc = r.headers.get("location", "")
            out["redirect"] = "https" if loc.startswith("https") else (str(r.status_code) or None)
    except Exception:
        out["redirect"] = None

    # httpx negotiates HTTP/1.1 without the h2 extra, so ask curl for the real
    # protocol; HTTP/3 is advertised in the Alt-Svc header.
    versions = []
    try:
        cr = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_version}",
                             "--http2", f"https://{domain}"],
                            capture_output=True, text=True, timeout=12)
        versions = {"2": ["HTTP/2"], "3": ["HTTP/3"], "1": ["HTTP/1.1"]}.get((cr.stdout or "").strip()[:1], [])
    except Exception:
        pass
    if "h3" in out["alt_svc"].lower() and "HTTP/3" not in versions:
        versions.append("HTTP/3")
    out["http_versions"] = versions
    out["http_version"] = " + ".join(versions) or None
    return out


def tls_layer(domain):
    try:
        ctx = ssl.create_default_context(cafile=certifi.where())
        with socket.create_connection((domain, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as tls:
                return {"tls_version": tls.version()}
    except Exception as e:
        return {"tls_version": None, "error": str(e)[:80]}


def origin_exposure(domain, fronted):
    """Pull subdomains from Certificate Transparency and flag any that resolve
    outside the CDN. If the apex is CDN-fronted, a host pointing straight at an
    origin IP lets an attacker bypass the CDN and hit the server directly."""
    result = {"subdomains": 0, "exposed_hosts": [], "error": None}

    records = None
    for _ in range(2):  # crt.sh is often slow; give it a second try
        try:
            with httpx.Client(timeout=35.0, headers={"User-Agent": UA}) as c:
                records = c.get(f"https://crt.sh/?q=%25.{domain}&output=json").json()
            break
        except Exception as e:
            result["error"] = str(e)[:80]
    if records is None:
        return result
    result["error"] = None

    names = set()
    for row in records:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if name.endswith(domain) and name != domain and " " not in name:
                names.add(name)
    result["subdomains"] = len(names)

    for name in sorted(names)[:25]:  # cap the probe for a quick pre-check
        try:
            ip = socket.gethostbyname(name)
        except Exception:
            continue
        behind_cdn = False
        try:
            # verify off on purpose: we only read headers, and a subdomain cert
            # may not match the hostname we hit.
            with httpx.Client(timeout=5.0, follow_redirects=False, verify=False,
                              headers={"User-Agent": UA}) as c:
                blob = "\n".join(f"{k.lower()}: {v.lower()}"
                                 for k, v in c.get(f"https://{name}").headers.items())
                behind_cdn = any(s in blob for sig in CDN_FINGERPRINTS.values() for s in sig)
        except Exception:
            behind_cdn = False
        if fronted and not behind_cdn:
            result["exposed_hosts"].append({"host": name, "ip": ip})
    return result


def score(dns_, http_, tls_, origin_):
    """Return (0-100 points, findings). A finding is (layer, severity, key, fmt)."""
    points, findings = 0, []

    # DNS resilience (25)
    if len(dns_["ns_providers"]) >= 2:
        points += 10
    else:
        findings.append(("dns", "med", "dns_single_provider", {}))
    if dns_["dnssec"]:
        points += 8
    else:
        findings.append(("dns", "low", "dns_no_dnssec", {}))
    if dns_["CAA"]:
        points += 4
    else:
        findings.append(("dns", "low", "dns_no_caa", {}))
    if len(dns_["A"]) >= 2 or dns_["AAAA"]:
        points += 3

    # Protection layer (30)
    if http_["cdn"]:
        points += 20
    else:
        findings.append(("protection", "high", "no_cdn", {}))
    if http_["waf"]:
        points += 7
    else:
        findings.append(("protection", "med", "no_waf", {}))
    if http_["rate_limit_hints"]:
        points += 3

    # Origin exposure (20)
    if origin_["exposed_hosts"]:
        findings.append(("origin", "crit", "origin_leak", {"n": len(origin_["exposed_hosts"])}))
    elif http_["cdn"]:
        points += 20
    else:
        points += 5

    # Transport / application (25)
    if http_["redirect"] == "https":
        points += 6
    else:
        findings.append(("transport", "med", "no_https_redirect", {}))
    if http_["hsts"]:
        points += 5
    else:
        findings.append(("transport", "low", "no_hsts", {}))
    if any(v in ("HTTP/2", "HTTP/3") for v in http_["http_versions"]):
        points += 7
    else:
        findings.append(("transport", "low", "no_modern_http", {"ver": http_["http_version"] or "-"}))
    if any(x in (tls_.get("tls_version") or "") for x in ("1.3", "1.2")):
        points += 4
    if len(http_["security_headers"]) >= 2:
        points += 3

    return min(100, points), findings


def report(domain, dns_, http_, tls_, origin_, lang):
    m = MSG[lang]
    points, findings = score(dns_, http_, tls_, origin_)
    line = "=" * 64
    print(line)
    print(f"  {m['title']}")
    print(f"  {m['domain']:9}: {domain}")
    print(f"  {m['method']:9}: {m['method_val']}")
    print(line)
    print(f"\n  {m['score']} : {points}/100\n")
    print(f"  {m['surface']}")
    print(f"  {m['a_records']:16}: {', '.join(dns_['A']) or '-'}")
    print(f"  {m['dns_prov']:16}: {', '.join(dns_['ns_providers']) or '-'}  (DNSSEC: {m['dnssec_on'] if dns_['dnssec'] else m['dnssec_off']})")
    print(f"  {m['cdn']:16}: {', '.join(http_['cdn']) or m['not_visible']}")
    print(f"  {m['waf']:16}: {', '.join(http_['waf']) or m['none']}")
    print(f"  {m['http']:16}: {http_['http_version']}   TLS: {tls_.get('tls_version')}   HSTS: {m['hsts_yes'] if http_['hsts'] else m['hsts_no']}")
    print(f"  {m['subdomains']:16}: {origin_['subdomains']} {m['subs_src']}")
    if origin_["exposed_hosts"]:
        print(f"  {m['exposed']}: {', '.join(h['host'] for h in origin_['exposed_hosts'])}")
    if origin_["error"]:
        print(f"  ({m['origin_check']}: {m['crt_fail']}: {origin_['error']})")

    print(f"\n  {m['findings']}")
    if not findings:
        print(f"  {m['no_findings']}")
    for layer, sev, key, fmt in sorted(findings, key=lambda f: SEV_RANK[f[1]]):
        impact, fix = (t.format(**fmt) for t in FTEXT[key][lang])
        print(f"  [{SEV[lang][sev]:7}] {LAYER[lang][layer]}: {impact}")
        print(f"            -> {m['fix']}: {fix}")
    print(f"\n{line}")
    print(f"  {m['note1']}")
    print(f"  {m['note2']}")
    print(line)
    return points, findings


def main():
    ap = argparse.ArgumentParser(description="Aegis - passive resilience pre-check")
    ap.add_argument("domain", nargs="?", help="domain you own or are authorized to test")
    ap.add_argument("--lang", choices=["en", "tr"], default="en", help="report language")
    args = ap.parse_args()
    if not args.domain:
        print(MSG[args.lang]["usage"])
        sys.exit(1)
    lang = args.lang
    domain = args.domain.strip().lower().replace("https://", "").replace("http://", "").rstrip("/")
    print(f"[Aegis] {MSG[lang]['scanning'].format(d=domain)}", file=sys.stderr)
    dns_ = dns_layer(domain)
    http_ = http_layer(domain)
    tls_ = tls_layer(domain)
    origin_ = origin_exposure(domain, fronted=bool(http_["cdn"]))
    report(domain, dns_, http_, tls_, origin_, lang)


if __name__ == "__main__":
    main()
