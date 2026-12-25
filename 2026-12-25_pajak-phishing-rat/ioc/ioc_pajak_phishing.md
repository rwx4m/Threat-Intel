# IOC List - Phishing pajak (DJP) dengan akses jarak jauh

| | |
|:---|:---|
| **Author** | rwx4m |
| **Date** | 2026-12-25 |
| **Version** | 1.0 |
| **TLP** | WHITE |
| **Reference** | https://sudo-rwx4m.my.id/phishing-pajak |

Semua indikator berasal dari analisis statis. Server pelaku tidak dihubungi, jadi status aktifnya tidak diketahui.

## Server kendali dan unduhan lanjutan

| Domain | Port | Fungsi |
|:---|:---|:---|
| `kkxqbh.top` | 6666/UDP | Server payload 6 (VTCP) |
| `edenco.cc` | 1623 | Server klien .NET (Reach 2.0.1, grup a8970) |
| `julongddc.com` | 443 | `https://julongddc.com/edenc.jpg` |

## Email dan situs umpan

```
rotiohha@xuewei.info   (dibaca dari foto layar; subjek: Nomor Audit:RK-28966/R 13)
xuewei.info
hnkdkj.com
fszhongbao.com
mcxsadmk-1537133168.cos.ap-jakarta.myqcloud.com
https://fszhongbao.com/haekp/
https://mcxsadmk-1537133168.cos.ap-jakarta.myqcloud.com/ceebik.tbz2
103.218.3.61
```

## SHA256

| SHA256 | Berkas |
|:---|:---|
| `ffca3f37cc7a532f5e78fffa65f74004e349eac3fa987b6803085e134ec8f525` | ceebik.tbz2 (arsip terunduh) |
| `ac9156777f7db87c33991641ae166ceac45dfb72ca101b469bfb6e95a6b3f6c0` | nvdaHelperRemote.dll (libEGL dimodifikasi) |
| `2e289cf784cb37d62faa30144dbae087fe39f0e317ae88f061b2783a79d32ae4` | tahap kedua ZQDS |
| `4035f1d6da12e17964a987bd982e099404ccb5d7c9a8259d51b090b7b6455578` | edenc.jpg (JPEG pembawa muatan) |
| `c768ba1e6a0167982c7b9be73e42429d4fb5471ef36b12101119d3da603efa25` | DLL side-loading di dalam edenc.jpg |
| `8ed95259300ca268279867d2999d9c4f6585c6c45308635fc39af87da27546b5` | injektor |
| `ddf9765703a53fc429ac9744624c978cede7fecc72e7e9a5844dde614a75f77f` | injektor per sesi |
| `4a040770fd81d0db9e04cb8dbd2e07e61969072962bb4e736b7c7001444cc2fa` | payload 6 (vtcp_server) |
| `a8468d64f35f45b40ddadf58370719db47c4a52e97d4a3f99ff9c02a3cd0004c` | payload 7 (pemuat .NET) |
| `8a19cb3da58572179dd5d9e4928cd19c64de329d10d7716440950e1d1c12fbb8` | klien .NET a8970 |
| `e6346e3087db2bfba4551fcf89d94ae49aa92dc22f0ec2b718187a96e3a3b83c` | DLL kamera |
| `08903334dfeedd5d3ee375a1e99ce767fc1e88d5e6f5299baa6566217dcb191d` | VTCP.dll (dibongkar) |

> `93dd8b7b393289f88493596faa4ae70054d9eb4fe47f2dd334f0c6bb5262f2a8` adalah program NVDA **asli** yang disalahgunakan sebagai pembawa. Pakai untuk berburu, jangan diblokir sebagai malware.

## Jejak di komputer

```
C:\Program Files\Windows Media Player\Mixed Reality.exe
C:\Program Files\Windows Media Player\nvdaHelperRemote.dll
C:\Windows\background.jpg
c:\kkooPPP
c:\kkqqexit
Service : MixedSvc ("Windows Mixed Reality Service")
Mutex   : Global\kkctsbnn
Mutex   : Global\ShitSetupOn26126k
Mutex   : bDL2e4fdv8gV  (klien .NET)
Cert    : CN=Reach Server, SHA256 6C86BDB440E1EE3925CD267F6B8291C15963B9ACADE55DC5F794D3FBCD73973A
```
