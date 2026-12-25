**English** | [Bahasa Indonesia](README.id.md)

# threat-intel - Indonesian tax phishing (DJP) delivering remote access

Detection rules and IOCs for a "Tax Office" email (19 December 2026) that installs two remote access tools on Windows.

Full report: https://sudo-rwx4m.my.id/phishing-pajak/en.html

## Overview

| Attribute | Detail |
|:---|:---|
| **Threat Type** | Phishing, DLL side-loading, remote access |
| **Target** | Indonesia (impersonates DJP, the tax authority) |
| **Chain** | email -> fake site -> archive -> genuine EXE + fake DLL -> code in memory -> JPEG carrying payloads -> 2 RATs |
| **Analysis** | Static only; no sample was executed |
| **TLP** | WHITE |

## Structure

```
ioc/ioc_pajak_phishing.md   indicators (in Indonesian)
yara/hnkdkj.yar             6 rules
sigma/hnkdkj-sigma.yml      4 rules
ids/hnkdkj.rules            Suricata rules
```

## Usage

```bash
yara -r yara/hnkdkj.yar /path/to/scan/
sigma convert -t <target> sigma/hnkdkj-sigma.yml
suricata -c /etc/suricata/suricata.yaml -S ids/hnkdkj.rules
```

SIDs start at 9100001.

## Testing limits

- YARA matches the samples. Payloads still encrypted inside edenc.jpg are not detected.
- Sigma syntax was checked; the rules were not tested on Windows logs.
- Suricata: the configuration loads, DNS and IP rules fired on synthetic traffic; TLS SNI rules were only syntax checked.
- The attacker servers were never contacted.
