# 🛡️ Scoutvane Aegis — Dayanıklılık Ön Kontrolü

<p align="center">
  <img src="assets/banner.png" alt="Scoutvane Aegis" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT"></a>
  <img src="https://img.shields.io/badge/python-3.8%2B-blue" alt="Python">
  <img src="https://img.shields.io/badge/mod-pasif%20%E2%80%A2%20salt--okunur-orange" alt="Pasif">
  <img src="https://img.shields.io/badge/sald%C4%B1r%C4%B1%20trafi%C4%9Fi-yok-red" alt="Saldırı trafiği yok">
</p>

<p align="center"><b>Alan adınıza bir saldırganın keşif anında baktığı gibi bakın — pasif, saniyeler içinde.</b></p>

<p align="center">🇬🇧 <a href="README.md">English version</a></p>

Aegis bir alan adına dışarıdan bakar — DNS, CDN/WAF, açıkta kalan sunucular, aktarım — ve bulduğunu **0–100 dayanıklılık skoruna** ve her biri için somut bir çözüme dönüştürür. Yalnızca herkese açık kayıtları (DNS, Certificate Transparency) okur ve siteye **sıradan bir ziyaretçi kadar** istek atar. **Saldırı trafiği yok, sömürü yok, güvenlik duvarını geçme yok.**

## Demo

<p align="center"><img src="assets/demo-tr.gif" alt="Aegis çalışırken" width="760"></p>

## Ne ölçer?

| Katman | Kontrol |
|---|---|
| **DNS** | A/AAAA kayıtları, NS sağlayıcı çeşitliliği (tek nokta arıza), DNSSEC, CAA |
| **Koruma** | Önünde CDN/DDoS koruması ve WAF var mı — başlık parmak izi: Cloudflare, Akamai, Fastly, CloudFront, Sucuri, Imperva, Azure Front Door, Bunny |
| **Origin sızıntısı** | Certificate Transparency kayıtlarından, CDN **dışında** çözülen alt alan adları — saldırganın korumayı baypas edip doğrudan vurabileceği açık |
| **Aktarım** | HTTP/2 & HTTP/3, TLS sürümü, HSTS, HTTP→HTTPS zorlaması, güvenlik başlıkları |

Sonuç: **0–100 skor**, önem sırasına dizilmiş bulgular ve her bulgu için somut bir çözüm.

## Kurulum

```bash
pip install httpx dnspython certifi
```

## Kullanım

```bash
python aegis_check.py --lang tr ornekalanadi.com
```

> Yalnızca **kendinize ait ya da yazılı izniniz olan** alan adlarında çalıştırın. (Varsayılan rapor dili İngilizce; Türkçe için `--lang tr`.)

### Örnek çıktı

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

## Nasıl çalışır (ve neyi asla yapmaz)

- **Pasif ve hafif:** DNS sorguları, tek bir Certificate Transparency sorgusu ve normal bir `GET`. Hepsi bu.
- **Saldırı yüzeyine dokunmaz:** flood, kaba kuvvet, zafiyet sömürüsü, güvenlik duvarını geçme **yoktur**. Şüpheli sayfalarla etkileşime girmez.
- **Veri saklamaz:** Sonuçları ekrana yazar, başka hiçbir yere göndermez.

## ⚠️ Yalnızca yetkili kullanım

Pasif olması, izinsiz taramayı meşru kılmaz. Skor bir tahmindir, garanti değildir; gerçek bir yük testi ayrı bir iştir ve yazılı sözleşme gerektirir.

## Yol haritası

- [ ] Kurumsal rapor çıktısı (PDF/HTML)
- [ ] Çok noktadan sürekli erişilebilirlik takibi
- [ ] Origin sızıntısı analizinin büyük alan adı ağaçlarında derinleştirilmesi
- [ ] Skor kurallarının gerçek verilerle ayarlanması

## Scoutvane

Bu depo, [Scoutvane](https://scoutvane.com)'in dayanıklılık motorunun açık çekirdeğidir. Kurumsal raporlama, sürekli çok noktadan izleme ve derin analiz Scoutvane Aegis ürününde sunulur.

## Lisans

MIT — bkz. [LICENSE](LICENSE).
