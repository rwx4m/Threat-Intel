[English](README.md) | **Bahasa Indonesia**

# threat-intel - Phishing Pajak (DJP) dengan akses jarak jauh

Aturan deteksi dan IOC untuk email "Kantor Pajak" (19 Desember 2026) yang mengantar dua pengendali jarak jauh ke Windows.

Laporan lengkap: https://sudo-rwx4m.my.id/phishing-pajak

## Overview

| Attribute | Detail |
|:---|:---|
| **Threat Type** | Phishing, DLL side-loading, remote access |
| **Target** | Indonesia (mengatasnamakan DJP) |
| **Chain** | email -> situs tiruan -> arsip -> EXE sah + DLL palsu -> kode di memori -> JPEG berisi muatan -> 2 RAT |
| **Analysis** | Statis; tidak ada sampel yang dijalankan |
| **TLP** | WHITE |

## Structure

```
ioc/ioc_pajak_phishing.md   indikator
yara/hnkdkj.yar             6 aturan
sigma/hnkdkj-sigma.yml      4 aturan
ids/hnkdkj.rules            aturan Suricata
```

## Usage

```bash
yara -r yara/hnkdkj.yar /path/to/scan/
sigma convert -t <target> sigma/hnkdkj-sigma.yml
suricata -c /etc/suricata/suricata.yaml -S ids/hnkdkj.rules
```

SID yang dipakai mulai 9100001.

## Batas pengujian

- YARA cocok dengan sampel. Muatan yang masih terenkripsi di dalam edenc.jpg tidak terdeteksi.
- Sigma diperiksa sintaksnya, belum diuji pada log Windows.
- Suricata: konfigurasi lolos, aturan DNS dan IP cocok pada trafik buatan; aturan TLS SNI hanya diperiksa sintaksnya.
- Server pelaku tidak pernah dihubungi.
