# Scoutvane Aegis — Dayanıklılık Ön Kontrolü / Resilience Pre-Check

<p align="center">
  <img src="assets/banner.png" alt="Scoutvane Aegis" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT">
  <img src="https://img.shields.io/badge/python-3.8%2B-blue" alt="Python">
  <img src="https://img.shields.io/badge/mode-passive%20%E2%80%A2%20read--only-orange" alt="Passive">
  <img src="https://img.shields.io/badge/attack%20traffic-none-red" alt="No attack traffic">
</p>

Bir alan adının DDoS ve ani yük karşısındaki **dışarıdan görünen** dayanıklılığını, hiçbir zarar vermeden ölçen küçük ve açık bir araç. Saldırı trafiği üretmez; sadece herkese açık kayıtları (DNS, Certificate Transparency) okur ve siteye **sıradan bir ziyaretçi kadar** istek atar.

> A small, open tool that measures the **externally visible** resilience of a domain against DDoS and traffic spikes — without causing any harm. It generates **no attack traffic**; it only reads public records (DNS, Certificate Transparency) and sends requests at the level of **an ordinary visitor**.

---

## ⚠️ Yetkili kullanım / Authorized use only

Bu aracı **yalnızca kendinize ait ya da yazılı izniniz olan** alan adlarında çalıştırın. Pasif olması, izinsiz kullanımı meşru kılmaz. Çıktısı bir tahmindir, garanti değildir; gerçek bir yük testi ayrı bir iştir ve yazılı sözleşme ister.

> Run this **only against domains you own or are explicitly authorized to assess**. Being passive does not make unauthorized use acceptable. The output is an estimate, not a guarantee; a real load test is a separate engagement and requires a written agreement.

---

## Ne ölçer? / What it checks

| Katman / Layer | Kontrol / Check |
|---|---|
| **DNS** | A/AAAA kayıtları, NS sağlayıcı çeşitliliği (tek nokta arıza), DNSSEC, CAA |
| **Koruma / Protection** | Önünde CDN/DDoS koruması ve WAF var mı (başlık parmak izi: Cloudflare, Akamai, Fastly, CloudFront, Sucuri, Imperva, Azure Front Door, Bunny) |
| **Origin sızıntısı / Origin leak** | Certificate Transparency kayıtlarından alt alan adları → CDN arkasında **olmayan**, doğrudan vurulabilir açık sunucular |
| **Aktarım / Transport** | HTTP/2 & HTTP/3, TLS sürümü, HSTS, HTTP→HTTPS zorlaması, güvenlik başlıkları |

Sonuç: **0–100 dayanıklılık skoru** + önem sırasına dizilmiş bulgular + her bulgu için somut çözüm.

---

## Kurulum / Install

```bash
pip install httpx dnspython certifi
```

## Kullanım / Usage

```bash
python aegis_check.py ornekalanadi.com
```

### Demo

<p align="center">
  <img src="assets/demo.gif" alt="Aegis çalışırken / Aegis in action" width="100%">
</p>

### Örnek çıktı / Example output

```
================================================================
  SCOUTVANE AEGIS - Dayaniklilik On Raporu
  Alan adi : ornekalanadi.com
  Yontem   : PASIF + ziyaretci duzeyi (saldiri/flood YOK)
================================================================

  DAYANIKLILIK SKORU : 75/100

  --- Dis gorunum ---
  DNS saglayici(lar): cloudflare.com  (DNSSEC: KAPALI)
  CDN/koruma       : cloudflare
  HTTP surumu      : HTTP/2 + HTTP/3   TLS: TLSv1.3   HSTS: var

  --- Bulgular (onem sirasiyla) ---
  [ORTA ] DNS: Tek DNS saglayicisi: saglayici cokerse alan adi erisilemez olur.
          -> Cozum: En az iki farkli DNS saglayicisi (ikincil DNS) ekleyin.
  ...
```

---

## Nasıl çalışır (ve neyi yapmaz) / How it works (and what it never does)

- **Pasif + hafif:** DNS sorguları, Certificate Transparency (crt.sh) sorgusu ve alan adına normal bir `GET` isteği. Hepsi bu.
- **Saldırı yok:** Flood, kaba kuvvet, zafiyet sömürüsü, güvenlik duvarını geçme girişimi **yoktur**. Şüpheli sayfaları tarayıcıyla açıp etkileşime girmez.
- **Veri saklamaz:** Çıktıyı ekrana yazar; bir yere veri göndermez.

> Passive and light: DNS lookups, one Certificate Transparency query, and a normal `GET` to the domain. No flooding, brute force, exploitation, or firewall-evasion. It stores nothing and sends your data nowhere.

---

## Yol haritası / Roadmap

Bu depo, motorun açık çekirdeğidir. Geliştirilecekler:

- [ ] Kurumsal rapor çıktısı (PDF/HTML)
- [ ] Çok noktadan sürekli erişilebilirlik takibi
- [ ] Origin sızıntısı kontrolünün büyük alan adı ağaçlarında derinleştirilmesi
- [ ] Skor kurallarının gerçek verilerle ayarlanması

> This repository is the open core of the engine. Planned: corporate report output, continuous multi-point availability monitoring, deeper origin-leak analysis, data-calibrated scoring.

---

## Scoutvane

Bu araç, [Scoutvane](https://scoutvane.com)'in dayanıklılık motorunun açık çekirdeğidir. Kurumsal raporlama, sürekli çok noktadan izleme ve derin analiz Scoutvane Aegis ürününde sunulur.

> This tool is the open core of [Scoutvane](https://scoutvane.com)'s resilience engine. Corporate reporting, continuous multi-point monitoring and deeper analysis are offered in the Scoutvane Aegis product.

---

## Lisans / License

MIT — bkz. [LICENSE](LICENSE).
