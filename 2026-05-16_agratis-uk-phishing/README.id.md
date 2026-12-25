[English](README.md) | **Bahasa Indonesia**

# threat-intel — a-gratis.uk Phishing Network

Aturan deteksi dan IOC untuk **jaringan phishing a-gratis.uk** yang mencatut program bantuan sosial pemerintah di Indonesia dan Malaysia.

Laporan teknis lengkap: https://sudo-rwx4m.my.id/projects/TI-Report_Phishing-Network_a-gratis-uk

---

## Ringkasan

| Atribut | Rincian |
|:---|:---|
| **Jenis ancaman** | Phishing dengan mencatut pemerintah |
| **Sasaran** | Indonesia 🇮🇩 (PKH Kemensos), Malaysia 🇲🇾 (PPR, Job Scam) |
| **Tujuan pelaku** | Mengambil alih akun Telegram |
| **Infrastruktur** | Cloudflare CDN + Next.js |
| **Aktif sejak** | 2026-03-20 (dari log CT) |
| **Terkonfirmasi aktif** | 2026-05-16 (kelima subdomain menjawab HTTP 200) |
| **TLP** | WHITE |

---

## Susunan berkas

```
.
├── ioc/
│   └── ioc_aGratisUK_network.md        # Domain, URL, IP, ID sertifikat, penanda isi
├── yara/
│   └── phishing_aGratisUK_network.yar  # 6 aturan YARA (per kampanye dan umum)
├── sigma/
│   └── phishing_aGratisUK_network.yml  # 4 aturan Sigma (proxy, DNS, jaringan)
└── ids/
    └── phishing_aGratisUK_network.rules # 7 aturan Snort/Suricata
```

---

## Subdomain aktif

Semuanya menjawab HTTP 200 pada 2026-05-16:

| Subdomain | Kampanye | Sasaran |
|:---|:---|:---|
| `bansos-terkini.a-gratis.uk` | Umpan PKH Kemensos, Rp 1.500.000 | Indonesia |
| `bantuan-ppr-terkini.a-gratis.uk` | Umpan program perumahan PPR | Malaysia |
| `daftar-segera.a-gratis.uk` | Formulir pendaftaran umum | Indonesia |
| `daftar-segeraa.a-gratis.uk` | Domain cadangan (isi sama) | Indonesia |
| `jawatan-kosong-terkini.a-gratis.uk` | Penipuan lowongan dengan gaji palsu | Malaysia |

---

## Aturan deteksi

### YARA (`yara/`)

| Aturan | Yang dideteksi | Keyakinan |
|:---|:---|:---|
| `Phishing_aGratisUK_Domain` | Halaman apa pun yang memuat `a-gratis.uk` | HIGH |
| `Phishing_aGratisUK_Indonesia_PKH` | Kampanye bansos-terkini | HIGH |
| `Phishing_aGratisUK_Malaysia_PPR` | Kampanye bantuan-ppr-terkini | HIGH |
| `Phishing_aGratisUK_Malaysia_JobScam` | Kampanye jawatan-kosong | HIGH |
| `Phishing_aGratisUK_Indonesia_Generic` | Kampanye daftar-segera | HIGH |
| `Phishing_aGratisUK_Network_Broad` | Varian kampanye mana pun | MEDIUM |

Semua string dicocokkan dengan sumber HTML asli yang diambil pada 2026-05-16.

**Cara pakai:**
```bash
yara -r yara/phishing_aGratisUK_network.yar /path/to/scan/
```

### Sigma (`sigma/`)

| Aturan | Sumber log | Keyakinan |
|:---|:---|:---|
| `Phishing a-gratis.uk — Domain Access via Proxy` | Web proxy | HIGH |
| `Phishing a-gratis.uk — Known Active Subdomains` | Web proxy | HIGH |
| `Phishing a-gratis.uk — DNS Resolution` | DNS | HIGH |
| `Phishing a-gratis.uk — Cloudflare IP + Host Header` | Network/Zeek | MEDIUM |

**Ubah ke format SIEM kamu:**
```bash
# Elastic
sigma convert -t lucene sigma/phishing_aGratisUK_network.yml

# Splunk
sigma convert -t splunk sigma/phishing_aGratisUK_network.yml

# QRadar
sigma convert -t qradar sigma/phishing_aGratisUK_network.yml
```

### Snort / Suricata (`ids/`)

7 aturan: pencocokan header Host HTTP per subdomain dan deteksi kueri DNS.

**Cara pakai:**
```bash
# Suricata
suricata -c /etc/suricata/suricata.yaml -S ids/phishing_aGratisUK_network.rules

# Snort 3
snort -c /etc/snort/snort.lua --plugin-path ids/phishing_aGratisUK_network.rules
```

> **Penting:** SID yang dipakai `9000001–9000007`. Pastikan tidak bentrok dengan aturan yang sudah ada sebelum dipasang.

---

## IOC ringkas

**Domain (blokir):**
```
a-gratis.uk
bansos-terkini.a-gratis.uk
bantuan-ppr-terkini.a-gratis.uk
daftar-segera.a-gratis.uk
daftar-segeraa.a-gratis.uk
jawatan-kosong-terkini.a-gratis.uk
```

**Pi-hole / berkas hosts:**
```
0.0.0.0 a-gratis.uk
0.0.0.0 bansos-terkini.a-gratis.uk
0.0.0.0 bantuan-ppr-terkini.a-gratis.uk
0.0.0.0 daftar-segera.a-gratis.uk
0.0.0.0 daftar-segeraa.a-gratis.uk
0.0.0.0 jawatan-kosong-terkini.a-gratis.uk
```

> **Catatan soal IP:** `104.21.43.223` dan `172.67.186.183` adalah proxy anycast Cloudflare. **Jangan** memblokir IP ini, karena melayani ribuan situs sah lain. Blokir berdasarkan domain saja.

---

## Metode

Semua IOC dan string deteksi diverifikasi lewat:

- Resolusi DNS lewat Google DoH
- Pencacahan log Certificate Transparency
- Perekaman header jawaban HTTP
- Perekaman sumber HTML dan ekstraksi string

Selama penyelidikan tidak ada eksploitasi aktif maupun pengiriman formulir.

---

## Lisensi

[MIT](LICENSE) — bebas dipakai, diubah, dan disebarkan dengan mencantumkan sumber.

---

**Penulis:** [rwx4m](https://sudo-rwx4m.my.id) | **Tanggal:** 2026-05-16 | **TLP:** WHITE
