---
name: tx1-hmac-license-key-extraction
description: TX1 HMAC License Key Extraction & Keygen. Tags: reverse-engineering, licensing, hmac, keygen, static-analysis
---

# TX1 HMAC License Key Extraction & Keygen

TX1 license scheme (offline HMAC). Reusable pattern: stack-built key from qwords, truncated HMAC, base32 HWID from MachineGuid.

TaiXiu_Standalone.exe offsets:
- verify: 0x140069B70
- key build: 0x14006C940
- HMAC-SHA256: 0x14006C9B0
- hex encode: 0x14006CBA0
- HWID gen: 0x140072150

Key = 5 qwords, little-endian -> 40 bytes:
TX-SUNWIN-RITMADA-2026-KEYMASTER66666666666666666666
tail bytes 0x433446392d31562d = "-V14C".

HWID: read MachineGuid from
HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
hwid = "TX-HWID-V1:" + base32(upper(SHA256(guid))) then strip '=' and add "HWID-" prefix.

Signature: hex(HMAC_SHA256(key, f"TX1|{expiry}|{HWID}")[:6]) -> 12 hex chars.
Key format: TX1-<date>-<HWID>-<sig> (4 fields split on '-'). Date parse ambiguous: try YYYYMMDD then DDMMYYYY.

Python:
import hmac,hashlib,base64
k=b'TX-SUNWIN-RITMADA-2026-KEYMASTER...'
guid='....'
h='TX-HWID-V1:'+base64.b32encode(hashlib.sha256(guid.upper().encode()).digest()).decode().rstrip('=')
d='20260101'
sig=hmac.new(k,f'TX1|{d}|{h}'.encode(),hashlib.sha256).hexdigest()[:12]
print(f'TX1-{d}-{h}-{sig}')
