# 🛡️ Scoutvane Aegis — Resilience Pre-Check

<p align="center">
  <img src="assets/banner.png" alt="Scoutvane Aegis" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT"></a>
  <img src="https://img.shields.io/badge/python-3.8%2B-blue" alt="Python">
  <img src="https://img.shields.io/badge/mode-passive%20%E2%80%A2%20read--only-orange" alt="Passive">
  <img src="https://img.shields.io/badge/attack%20traffic-none-red" alt="No attack traffic">
</p>

<p align="center"><b>See your domain the way an attacker does during reconnaissance — passively, in seconds.</b></p>

<p align="center">🇹🇷 <a href="README.tr.md">Türkçe sürüm için tıklayın</a></p>

Aegis looks at a domain from the outside — DNS, CDN/WAF, exposed origins, transport — and turns what it finds into a **0–100 resilience score** with concrete fixes. It reads only public records (DNS, Certificate Transparency) and makes ordinary visitor-level requests. **No attack traffic, no exploitation, no firewall evasion.**

## Demo

<p align="center"><img src="assets/demo.gif" alt="Aegis in action" width="760"></p>

## What it checks

| Layer | Check |
|---|---|
| **DNS** | A/AAAA records, nameserver redundancy (single point of failure), DNSSEC, CAA |
| **Protection** | CDN / DDoS protection and WAF in front — header fingerprint for Cloudflare, Akamai, Fastly, CloudFront, Sucuri, Imperva, Azure Front Door, Bunny |
| **Origin leak** | Subdomains from Certificate Transparency that resolve **outside** the CDN — a direct-hit bypass an attacker can abuse |
| **Transport** | HTTP/2 & HTTP/3, TLS version, HSTS, HTTP→HTTPS redirect, security headers |

The result is a **0–100 score**, findings ordered by severity, and a concrete fix for each.

## Install

```bash
pip install httpx dnspython certifi
```

## Usage

```bash
python aegis_check.py example.com
```

> Run it **only** against domains you own or are explicitly authorized to assess.
> A Turkish report is available with `--lang tr`.

### Example output

```
================================================================
  SCOUTVANE AEGIS - Resilience Pre-Check
  Domain   : example.com
  Method   : PASSIVE + visitor-level (NO attack/flood)
================================================================

  RESILIENCE SCORE : 75/100

  --- External surface ---
  DNS provider(s) : cloudflare.com  (DNSSEC: OFF)
  CDN/protection  : cloudflare
  HTTP            : HTTP/2 + HTTP/3   TLS: TLSv1.3   HSTS: yes

  --- Findings (by severity) ---
  [MED ] DNS: Single DNS provider: if it fails, the domain becomes unreachable.
         -> Fix: Add at least one more independent DNS provider (secondary DNS).
  ...
```

## How it works (and what it never does)

- **Passive & light:** DNS lookups, one Certificate Transparency query, and a normal `GET`. That's all.
- **No attack surface touched:** no flooding, brute force, exploitation, or firewall-evasion. It never interacts with suspicious pages.
- **Stores nothing:** results print to your terminal and go nowhere else.

## ⚠️ Authorized use only

Being passive does not make unauthorized scanning acceptable. The score is an estimate, not a guarantee; a real load test is a separate engagement and requires a written agreement.

## Roadmap

- [ ] Corporate report output (PDF/HTML)
- [ ] Continuous multi-point availability monitoring
- [ ] Deeper origin-leak analysis across large domain trees
- [ ] Data-calibrated scoring

## Scoutvane

This is the open core of [Scoutvane](https://scoutvane.com)'s resilience engine. Corporate reporting, continuous multi-point monitoring and deeper analysis live in the Scoutvane Aegis product.

## License

MIT — see [LICENSE](LICENSE).
