#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Scoutvane Aegis - Dayaniklilik On Kontrolu (IZOLE PROTOTIP, Adim 1)
===================================================================
Bir alan adinin DDoS/ani yuk karsisinda dis gorunen dayanikliligini ZARAR VERMEDEN olcer.
Yalnizca (1) pasif public veri (DNS, crt.sh sertifika kayitlari) ve (2) siradan ziyaretci
kadar HTTP istegi kullanir. Saldiri/flood YOK, sömürü YOK, firewall'i gecme YOK.

Kullanim:  python aegis_check.py <alan_adi>        (yalnizca KENDI alan adiniz / yetkili)
Ornek:     python aegis_check.py scoutvane.com

Bu bir prototiptir; canli Scoutvane koduna bagli degildir. Cikti: katman katman bulgular + 0-100 skor.
"""
import sys
import socket
import ssl
import subprocess
import certifi
import httpx
import dns.resolver
import dns.name

UA = "Aegis-Resilience-Check/0.1 (passive; authorized use only)"
TIMEOUT = 8.0

# Baslik parmak izinden CDN/WAF tespiti (yalniz ACIKLAMA; saldiri yok).
CDN_SIGNS = {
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
WAF_SIGNS = {
    "cloudflare wafs": ["cf-ray"],
    "sucuri waf": ["x-sucuri"],
    "imperva waf": ["x-iinfo"],
    "akamai waf": ["akamaighost"],
}


def _resolve(name, rtype):
    try:
        r = dns.resolver.resolve(name, rtype, lifetime=TIMEOUT)
        return [x.to_text() for x in r]
    except Exception:
        return []


def dns_katmani(domain):
    out = {}
    out["A"] = _resolve(domain, "A")
    out["AAAA"] = _resolve(domain, "AAAA")
    ns = _resolve(domain, "NS")
    out["NS"] = sorted(n.rstrip(".").lower() for n in ns)
    # Farkli NS saglayici sayisi (kaba): kayitlarin kok alan adi (son iki etiket)
    saglayici = {".".join(n.split(".")[-2:]) for n in out["NS"]}
    out["NS_saglayici"] = sorted(saglayici)
    out["CAA"] = _resolve(domain, "CAA")
    # DNSSEC: DNSKEY var mi (kaba gosterge)
    out["DNSKEY"] = bool(_resolve(domain, "DNSKEY"))
    return out


def http_katmani(domain):
    out = {"https_ok": False, "http_yonlendirme": None, "cdn": [], "waf": [], "http_surum": None,
           "hsts": False, "guvenlik_basliklari": [], "rate_limit_ipuclari": [], "server": None}
    # HTTPS
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=True, headers={"User-Agent": UA}, verify=True) as c:
            r = c.get(f"https://{domain}")
            out["https_ok"] = True
            hl = {k.lower(): v for k, v in r.headers.items()}
            out["alt_svc"] = hl.get("alt-svc", "")
            blob = "\n".join(f"{k}: {v.lower()}" for k, v in hl.items())
            out["server"] = hl.get("server")
            for ad, isaretler in CDN_SIGNS.items():
                if any(s in blob for s in isaretler):
                    out["cdn"].append(ad)
            for ad, isaretler in WAF_SIGNS.items():
                if any(s in blob for s in isaretler):
                    out["waf"].append(ad)
            out["hsts"] = "strict-transport-security" in hl
            for h in ("content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy"):
                if h in hl:
                    out["guvenlik_basliklari"].append(h)
            for h in hl:
                if "ratelimit" in h.replace("-", "") or h in ("retry-after",):
                    out["rate_limit_ipuclari"].append(h)
    except Exception as e:
        out["https_hata"] = str(e)[:120]
    # HTTP -> HTTPS yonlendirme?
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=False, headers={"User-Agent": UA}) as c:
            r = c.get(f"http://{domain}")
            loc = r.headers.get("location", "")
            out["http_yonlendirme"] = "https" if loc.startswith("https") else (f"{r.status_code}" if r.status_code else None)
    except Exception:
        out["http_yonlendirme"] = "erisilemedi"
    # HTTP/2 ve HTTP/3 tespiti: httpx'te h2 paketi yoksa yaniltir; curl (negotiated) + alt-svc ile dogru olc
    surumler = []
    try:
        cr = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_version}", "--http2",
                             f"https://{domain}"], capture_output=True, text=True, timeout=12)
        v = (cr.stdout or "").strip()
        if v.startswith("2"):
            surumler.append("HTTP/2")
        elif v.startswith("3"):
            surumler.append("HTTP/3")
        elif v.startswith("1"):
            surumler.append("HTTP/1.1")
    except Exception:
        pass
    if "h3" in (out.get("alt_svc", "") or "").lower() and "HTTP/3" not in surumler:
        surumler.append("HTTP/3")
    out["http_surumler"] = surumler
    out["http_surum"] = " + ".join(surumler) if surumler else None
    return out


def tls_katmani(domain):
    try:
        ctx = ssl.create_default_context(cafile=certifi.where())
        with socket.create_connection((domain, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                return {"tls_surum": ssock.version()}
    except Exception as e:
        return {"tls_surum": None, "hata": str(e)[:80]}


def origin_sizintisi(domain, ana_cdn):
    """crt.sh'ten alt alan adlarini al (pasif), coz, CDN arkasinda olmayan acik hostlari isaretle.
    'ana_cdn' bos degilse ana site CDN arkasindadir; CDN'siz cozulen alt alan adi olasi origin sizintisidir."""
    sonuc = {"alt_alan_sayisi": 0, "acik_hostlar": [], "hata": None}
    kayitlar = None
    for _ in range(2):
        try:
            with httpx.Client(timeout=35.0, headers={"User-Agent": UA}) as c:
                r = c.get(f"https://crt.sh/?q=%25.{domain}&output=json")
                kayitlar = r.json()
            break
        except Exception as e:
            sonuc["hata"] = f"crt.sh erisilemedi: {str(e)[:80]}"
    if kayitlar is None:
        return sonuc
    sonuc["hata"] = None
    adlar = set()
    for k in kayitlar:
        for ad in str(k.get("name_value", "")).splitlines():
            ad = ad.strip().lower().lstrip("*.")
            if ad.endswith(domain) and ad != domain and " " not in ad:
                adlar.add(ad)
    sonuc["alt_alan_sayisi"] = len(adlar)
    # Cok fazla olabilir: ilk 25'i incele (prototip siniri)
    for ad in sorted(adlar)[:25]:
        ip = ""
        try:
            ip = socket.gethostbyname(ad)
        except Exception:
            continue
        # Bu host CDN basliklari donduruyor mu? (kaba kontrol)
        cdn_arkasinda = False
        try:
            with httpx.Client(timeout=5.0, follow_redirects=False, headers={"User-Agent": UA}, verify=False) as c:
                rr = c.get(f"https://{ad}")
                blob = "\n".join(f"{k.lower()}: {v.lower()}" for k, v in rr.headers.items())
                cdn_arkasinda = any(any(s in blob for s in isaretler) for isaretler in CDN_SIGNS.values())
        except Exception:
            cdn_arkasinda = False
        if ana_cdn and not cdn_arkasinda:
            sonuc["acik_hostlar"].append({"host": ad, "ip": ip})
    return sonuc


def skorla(dns_, http_, tls_, origin_):
    puan, bulgular = 0, []

    # --- DNS dayanikliligi (25) ---
    if len(dns_["NS_saglayici"]) >= 2:
        puan += 10
    else:
        bulgular.append(("DNS", "orta", "Tek DNS saglayicisi: saglayici cökerse alan adi erisilemez olur.",
                         "En az iki farkli DNS saglayicisi (ikincil DNS) ekleyin."))
    if dns_["DNSKEY"]:
        puan += 8
    else:
        bulgular.append(("DNS", "dusuk", "DNSSEC yok: DNS yaniti sahtelenebilir (cache poisoning).",
                         "Alan adi saglayicinizda DNSSEC'i acin."))
    if dns_["CAA"]:
        puan += 4
    else:
        bulgular.append(("DNS", "dusuk", "CAA kaydi yok: yetkisiz sertifika uretimini sinirlamaz.",
                         "CAA kaydi ekleyin (hangi CA sertifika verebilir)."))
    if len(dns_["A"]) >= 2 or dns_["AAAA"]:
        puan += 3

    # --- Koruma katmani (30) ---
    if http_["cdn"]:
        puan += 20
    else:
        bulgular.append(("Koruma", "yuksek", "Onunde CDN/DDoS korumasi gorunmuyor: sunucu dogrudan hedef.",
                         "Cloudflare gibi bir CDN/DDoS korumasi arkasina alin, origin IP'yi gizleyin."))
    if http_["waf"]:
        puan += 7
    else:
        bulgular.append(("Koruma", "orta", "WAF izi yok: uygulama katmani (L7) saldirilarina acik olabilir.",
                         "Bir WAF ( or. CDN'in WAF'i) etkinlestirin."))
    if http_["rate_limit_ipuclari"]:
        puan += 3

    # --- Origin sizintisi (20) ---
    if origin_.get("acik_hostlar"):
        bulgular.append(("Origin", "kritik",
                         f"CDN arkasinda OLMAYAN {len(origin_['acik_hostlar'])} host bulundu: saldirgan CDN'i baypas edip dogrudan vurabilir.",
                         "Bu hostlari da CDN arkasina alin ya da disa kapatin; gercek sunucu IP'sini gizleyin."))
    elif http_["cdn"]:
        puan += 20  # CDN var ve acik host yok
    else:
        puan += 5

    # --- Uygulama/aktarim (25) ---
    if http_["http_yonlendirme"] == "https":
        puan += 6
    else:
        bulgular.append(("Aktarim", "orta", "HTTP -> HTTPS yonlendirmesi net degil.",
                         "Tum HTTP trafigini HTTPS'e kalici (301) yonlendirin."))
    if http_["hsts"]:
        puan += 5
    else:
        bulgular.append(("Aktarim", "dusuk", "HSTS yok.", "Strict-Transport-Security basligi ekleyin."))
    surumler = http_.get("http_surumler") or []
    if any(s in ("HTTP/2", "HTTP/3") for s in surumler):
        puan += 7
    else:
        bulgular.append(("Aktarim", "dusuk", f"Modern HTTP (h2/h3) tespit edilemedi: {http_.get('http_surum') or '-'}.",
                         "HTTP/2 veya HTTP/3 acin (cok sayida es zamanli istege daha dayanikli)."))
    tlsv = (tls_.get("tls_surum") or "")
    if "1.3" in tlsv or "1.2" in tlsv:
        puan += 4
    if len(http_["guvenlik_basliklari"]) >= 2:
        puan += 3

    return min(100, puan), bulgular


def rapor(domain, dns_, http_, tls_, origin_):
    puan, bulgular = skorla(dns_, http_, tls_, origin_)
    L = "=" * 64
    print(L)
    print(f"  SCOUTVANE AEGIS - Dayaniklilik On Raporu")
    print(f"  Alan adi : {domain}")
    print(f"  Yontem   : PASIF + ziyaretci duzeyi (saldiri/flood YOK)")
    print(L)
    print(f"\n  DAYANIKLILIK SKORU : {puan}/100\n")
    print("  --- Dis gorunum ---")
    print(f"  A kayitlari      : {', '.join(dns_['A']) or '-'}")
    print(f"  DNS saglayici(lar): {', '.join(dns_['NS_saglayici']) or '-'}  (DNSSEC: {'acik' if dns_['DNSKEY'] else 'KAPALI'})")
    print(f"  CDN/koruma       : {', '.join(http_['cdn']) or 'GORUNMUYOR'}")
    print(f"  WAF izi          : {', '.join(http_['waf']) or 'yok'}")
    print(f"  HTTP surumu      : {http_['http_surum']}   TLS: {tls_.get('tls_surum')}   HSTS: {'var' if http_['hsts'] else 'yok'}")
    print(f"  Alt alan adi     : {origin_.get('alt_alan_sayisi', 0)} (sertifika kayitlarindan, pasif)")
    if origin_.get("acik_hostlar"):
        print(f"  !! Acik host(lar): {', '.join(h['host'] for h in origin_['acik_hostlar'])}")
    if origin_.get("hata"):
        print(f"  (origin kontrolu: {origin_['hata']})")

    print("\n  --- Bulgular (onem sirasiyla) ---")
    sira = {"kritik": 0, "yuksek": 1, "orta": 2, "dusuk": 3}
    if not bulgular:
        print("  Belirgin bir zayiflik gorulmedi.")
    for katman, onem, etki, cozum in sorted(bulgular, key=lambda b: sira.get(b[1], 9)):
        print(f"  [{onem.upper():7}] {katman}: {etki}")
        print(f"            -> Cozum: {cozum}")
    print(f"\n{L}")
    print("  Not: Bu PASIF bir on tahmindir, garanti degil. Yalnizca kendi/ yetkili")
    print("  alan adlarinizda calistirin. Gercek yuk testi ayri, yazili izinle yapilir.")
    print(L)
    return puan, bulgular


def main():
    if len(sys.argv) < 2:
        print("Kullanim: python aegis_check.py <alan_adi>   (yalnizca kendi/yetkili alan adiniz)")
        sys.exit(1)
    domain = sys.argv[1].strip().lower().replace("https://", "").replace("http://", "").rstrip("/")
    print(f"[Aegis] {domain} inceleniyor (pasif)...", file=sys.stderr)
    dns_ = dns_katmani(domain)
    http_ = http_katmani(domain)
    tls_ = tls_katmani(domain)
    origin_ = origin_sizintisi(domain, ana_cdn=bool(http_["cdn"]))
    rapor(domain, dns_, http_, tls_, origin_)


if __name__ == "__main__":
    main()
