#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Aegis - passive resilience pre-check for a domain.

Estimates how exposed a domain is to DDoS / traffic spikes using only public
data (DNS, Certificate Transparency) and ordinary visitor-level HTTPS requests.
No attack traffic, no exploitation, no firewall evasion.

Usage:
    python aegis_check.py example.com    # domains you own or are authorized to test
"""
import sys
import ssl
import socket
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
        out["redirect"] = "erisilemedi"

    # httpx negotiates HTTP/1.1 without the h2 extra, so ask curl for the real
    # protocol; HTTP/3 is advertised in the Alt-Svc header.
    versions = []
    try:
        cr = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_version}",
                             "--http2", f"https://{domain}"],
                            capture_output=True, text=True, timeout=12)
        v = (cr.stdout or "").strip()
        versions = {"2": ["HTTP/2"], "3": ["HTTP/3"], "1": ["HTTP/1.1"]}.get(v[:1], [])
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
            result["error"] = f"crt.sh erisilemedi: {str(e)[:80]}"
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
    points, findings = 0, []

    # DNS resilience (25)
    if len(dns_["ns_providers"]) >= 2:
        points += 10
    else:
        findings.append(("DNS", "orta", "Tek DNS saglayicisi: saglayici cökerse alan adi erisilemez olur.",
                         "En az iki farkli DNS saglayicisi (ikincil DNS) ekleyin."))
    if dns_["dnssec"]:
        points += 8
    else:
        findings.append(("DNS", "dusuk", "DNSSEC yok: DNS yaniti sahtelenebilir (cache poisoning).",
                         "Alan adi saglayicinizda DNSSEC'i acin."))
    if dns_["CAA"]:
        points += 4
    else:
        findings.append(("DNS", "dusuk", "CAA kaydi yok: yetkisiz sertifika uretimini sinirlamaz.",
                         "CAA kaydi ekleyin (hangi CA sertifika verebilir)."))
    if len(dns_["A"]) >= 2 or dns_["AAAA"]:
        points += 3

    # Protection layer (30)
    if http_["cdn"]:
        points += 20
    else:
        findings.append(("Koruma", "yuksek", "Onunde CDN/DDoS korumasi gorunmuyor: sunucu dogrudan hedef.",
                         "Cloudflare gibi bir CDN/DDoS korumasi arkasina alin, origin IP'yi gizleyin."))
    if http_["waf"]:
        points += 7
    else:
        findings.append(("Koruma", "orta", "WAF izi yok: uygulama katmani (L7) saldirilarina acik olabilir.",
                         "Bir WAF etkinlestirin (orn. CDN'inizin WAF'i)."))
    if http_["rate_limit_hints"]:
        points += 3

    # Origin exposure (20)
    if origin_["exposed_hosts"]:
        findings.append(("Origin", "kritik",
                         f"CDN arkasinda OLMAYAN {len(origin_['exposed_hosts'])} host bulundu: saldirgan CDN'i baypas edip dogrudan vurabilir.",
                         "Bu hostlari da CDN arkasina alin ya da disa kapatin; gercek sunucu IP'sini gizleyin."))
    elif http_["cdn"]:
        points += 20
    else:
        points += 5

    # Transport / application (25)
    if http_["redirect"] == "https":
        points += 6
    else:
        findings.append(("Aktarim", "orta", "HTTP -> HTTPS yonlendirmesi net degil.",
                         "Tum HTTP trafigini HTTPS'e kalici (301) yonlendirin."))
    if http_["hsts"]:
        points += 5
    else:
        findings.append(("Aktarim", "dusuk", "HSTS yok.", "Strict-Transport-Security basligi ekleyin."))
    if any(v in ("HTTP/2", "HTTP/3") for v in http_["http_versions"]):
        points += 7
    else:
        findings.append(("Aktarim", "dusuk", f"Modern HTTP (h2/h3) tespit edilemedi: {http_['http_version'] or '-'}.",
                         "HTTP/2 veya HTTP/3 acin (cok sayida es zamanli istege daha dayanikli)."))
    if any(x in (tls_.get("tls_version") or "") for x in ("1.3", "1.2")):
        points += 4
    if len(http_["security_headers"]) >= 2:
        points += 3

    return min(100, points), findings


def report(domain, dns_, http_, tls_, origin_):
    points, findings = score(dns_, http_, tls_, origin_)
    line = "=" * 64
    print(line)
    print("  SCOUTVANE AEGIS - Dayaniklilik On Raporu")
    print(f"  Alan adi : {domain}")
    print("  Yontem   : PASIF + ziyaretci duzeyi (saldiri/flood YOK)")
    print(line)
    print(f"\n  DAYANIKLILIK SKORU : {points}/100\n")
    print("  --- Dis gorunum ---")
    print(f"  A kayitlari      : {', '.join(dns_['A']) or '-'}")
    print(f"  DNS saglayici(lar): {', '.join(dns_['ns_providers']) or '-'}  (DNSSEC: {'acik' if dns_['dnssec'] else 'KAPALI'})")
    print(f"  CDN/koruma       : {', '.join(http_['cdn']) or 'GORUNMUYOR'}")
    print(f"  WAF izi          : {', '.join(http_['waf']) or 'yok'}")
    print(f"  HTTP surumu      : {http_['http_version']}   TLS: {tls_.get('tls_version')}   HSTS: {'var' if http_['hsts'] else 'yok'}")
    print(f"  Alt alan adi     : {origin_['subdomains']} (sertifika kayitlarindan, pasif)")
    if origin_["exposed_hosts"]:
        print(f"  !! Acik host(lar): {', '.join(h['host'] for h in origin_['exposed_hosts'])}")
    if origin_["error"]:
        print(f"  (origin kontrolu: {origin_['error']})")

    print("\n  --- Bulgular (onem sirasiyla) ---")
    rank = {"kritik": 0, "yuksek": 1, "orta": 2, "dusuk": 3}
    if not findings:
        print("  Belirgin bir zayiflik gorulmedi.")
    for layer, severity, impact, fix in sorted(findings, key=lambda f: rank.get(f[1], 9)):
        print(f"  [{severity.upper():7}] {layer}: {impact}")
        print(f"            -> Cozum: {fix}")
    print(f"\n{line}")
    print("  Not: Bu PASIF bir on tahmindir, garanti degil. Yalnizca kendi/ yetkili")
    print("  alan adlarinizda calistirin. Gercek yuk testi ayri, yazili izinle yapilir.")
    print(line)
    return points, findings


def main():
    if len(sys.argv) < 2:
        print("Kullanim: python aegis_check.py <alan_adi>   (yalnizca kendi/yetkili alan adiniz)")
        sys.exit(1)
    domain = sys.argv[1].strip().lower().replace("https://", "").replace("http://", "").rstrip("/")
    print(f"[Aegis] {domain} inceleniyor (pasif)...", file=sys.stderr)
    dns_ = dns_layer(domain)
    http_ = http_layer(domain)
    tls_ = tls_layer(domain)
    origin_ = origin_exposure(domain, fronted=bool(http_["cdn"]))
    report(domain, dns_, http_, tls_, origin_)


if __name__ == "__main__":
    main()
