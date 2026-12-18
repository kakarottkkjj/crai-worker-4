#!/usr/bin/env python3
"""
CRAI 24/7 Gmail IMAP Bank Payment Watcher (0 VND, unlimited transactions, 0 bank password).
Reads Gmail App Password strictly from /opt/crai/.mailpay.env (chmod 600),
verifies bank sender domain + SPF/DKIM pass (anti-spoofing), parses incoming
VND credit alerts (MB Bank & major VN banks), and POSTs matching CRAI / CRAITG
transfers directly to local http://127.0.0.1:8080/api/v1/billing/webhook.
"""

import datetime
import email
import email.header
import email.utils
import hashlib
import html
import imaplib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from email.errors import MessageError
from http.client import HTTPException
from pathlib import Path

ENV_PATH = Path("/opt/crai/.mailpay.env")
PORTAL_JSON = Path("/opt/crai/portal/_state/portal.json")
SEEN_PATH = Path("/opt/crai/mail-pay-seen.json")
WEBHOOK_URL = os.environ.get("CRAI_WEBHOOK_URL", "http://127.0.0.1:8080/api/v1/billing/webhook")

DEFAULT_ALLOWED_DOMAINS = (
    "mbbank.com.vn",
    "vietcombank.com.vn",
    "techcombank.com.vn",
    "acb.com.vn",
    "tpb.com.vn",
    "bidv.com.vn",
    "vpbank.com.vn",
    "vietinbank.vn",
    "ocb.com.vn",
    "timo.vn",
    "cake.vn",
    "momo.vn",
)

MEMO_RE = re.compile(r"\b(CRAI(?:TG|O)?[\s_-]*[A-Za-z0-9]{5,16})\b", re.IGNORECASE)
CREDIT_AMOUNT_PATTERNS = [
    # Explicit +50,000 VND / +50.000đ / + 100,000 VND
    re.compile(r"\+\s*([0-9]{1,3}(?:[.,][0-9]{3})+|[0-9]{4,10})\s*(?:VND|VNĐ|đ|d\b)", re.IGNORECASE),
    # "Ghi có: 50,000 VND" / "Số tiền ghi có: 50.000 VND" / "Credit: 50,000"
    re.compile(r"(?:ghi\s*c[oó]|ti[eề]n\s*v[aà]o|s[oố]\s*ti[eề]n\s*nh[aậ]n|credit\s*amount)[^\d+-]{0,20}\+?\s*([0-9]{1,3}(?:[.,][0-9]{3})+|[0-9]{4,10})\s*(?:VND|VNĐ|đ)?", re.IGNORECASE),
    # "PS: +50,000" / "Biến động: +50,000"
    re.compile(r"(?:ps|bi[eế]n\s*[dđ][oộ]ng|s[oố]\s*ti[eề]n)[^\d+-]{0,16}\+\s*([0-9]{1,3}(?:[.,][0-9]{3})+|[0-9]{4,10})", re.IGNORECASE),
]
DEBIT_MARKER_RE = re.compile(r"(?:ghi\s*n[oợ]|ti[eề]n\s*ra|debit\s*amount|(?:ps|bi[eế]n\s*[dđ][oộ]ng|s[oố]\s*ti[eề]n)[^\d+-]{0,16}-\s*[0-9])", re.IGNORECASE)
TX_REF_RE = re.compile(r"\b(FT\d{8,18}|MBVCB\.\d{6,18}|[A-Z]{2,4}\d{10,18})\b")


def load_env(path: Path) -> dict:
    out = {}
    if not path.exists():
        return out
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def get_webhook_secret(env: dict) -> str:
    if env.get("CRAI_WEBHOOK_SECRET"):
        return env["CRAI_WEBHOOK_SECRET"]
    try:
        d = json.loads(PORTAL_JSON.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    config = d.get("systemConfig") if isinstance(d, dict) else None
    return str(config.get("webhookSecret") or "").strip() if isinstance(config, dict) else ""


def load_seen() -> list:
    try:
        data = json.loads(SEEN_PATH.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return data[-3000:]
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as e:
        print(f"[mail-pay] warn load_seen: {e}", flush=True)
    return []


def save_seen(refs: list) -> None:
    try:
        tmp = SEEN_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(refs[-3000:]), encoding="utf-8")
        tmp.replace(SEEN_PATH)
    except (OSError, TypeError, ValueError) as e:
        print(f"[mail-pay] warn save_seen: {e}", flush=True)


def decode_header_str(val: str) -> str:
    if not val:
        return ""
    parts = email.header.decode_header(val)
    out = []
    for chunk, enc in parts:
        if isinstance(chunk, bytes):
            try:
                out.append(chunk.decode(enc or "utf-8", errors="replace"))
            except (LookupError, UnicodeError):
                out.append(chunk.decode("utf-8", errors="replace"))
        else:
            out.append(str(chunk))
    return "".join(out)


def extract_text_from_message(msg: email.message.Message) -> str:
    chunks = []
    subj = decode_header_str(msg.get("Subject", ""))
    if subj:
        chunks.append(subj)
    if msg.is_multipart():
        for part in msg.walk():
            ctype = (part.get_content_type() or "").lower()
            disp = (part.get("Content-Disposition") or "").lower()
            if "attachment" in disp or ctype not in ("text/plain", "text/html"):
                continue
            payload = part.get_payload(decode=True)
            if not payload:
                continue
            charset = part.get_content_charset() or "utf-8"
            txt = payload.decode(charset, errors="replace")
            if ctype == "text/html":
                txt = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", txt, flags=re.IGNORECASE | re.DOTALL)
                txt = re.sub(r"<[^>]+>", " ", txt)
                txt = html.unescape(txt)
            chunks.append(txt)
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            charset = msg.get_content_charset() or "utf-8"
            txt = payload.decode(charset, errors="replace")
            if (msg.get_content_type() or "").lower() == "text/html":
                txt = re.sub(r"<[^>]+>", " ", txt)
                txt = html.unescape(txt)
            chunks.append(txt)
    return re.sub(r"\s+", " ", " ".join(chunks)).strip()


def is_trusted_bank_sender(from_hdr: str, auth_results: str, allowed_domains: tuple, require_auth: bool = True) -> bool:
    _, addr = email.utils.parseaddr(from_hdr or "")
    addr = addr.strip().lower()
    if "@" not in addr:
        return False
    domain = addr.split("@", 1)[1]
    domain_ok = any(domain == d or domain.endswith("." + d) for d in allowed_domains)
    if not domain_ok:
        return False
    if require_auth:
        ar = (auth_results or "").lower()
        if not ("dkim=pass" in ar or "spf=pass" in ar):
            return False
    return True


def parse_bank_credit_email(from_hdr: str, auth_results: str, body_text: str, msg_id: str = "", allowed_domains=DEFAULT_ALLOWED_DOMAINS, require_auth: bool = True):
    """
    Returns dict {amount_vnd, memo, ref_id} if email is a verified incoming credit
    containing a CRAI / CRAITG / CRAIO memo; otherwise returns None.
    """
    if not is_trusted_bank_sender(from_hdr, auth_results, allowed_domains, require_auth=require_auth):
        return None
    memo_m = MEMO_RE.search(body_text or "")
    if not memo_m:
        return None
    # Anti-memo-injection: ONLY parse the transaction amount from the bank header section
    # strictly BEFORE "Noi dung" / "Content" / the customer's CRAI memo so an attacker
    # transferring 1,000 VND with memo "+999,000,000 VND CRAITG ..." can NEVER spoof the amount!
    cut_idx = memo_m.start()
    nd_m = re.search(r"(?:n[oộ]i\s*dung|di[eễ]n\s*gi[aả]i|description|remark|l[oờ]i\s*nh[aắ]n)\s*[:\-]?", body_text, re.IGNORECASE)
    if nd_m and nd_m.start() < cut_idx:
        cut_idx = nd_m.start()
    amount_zone = body_text[:cut_idx]
    amount_vnd = 0
    for pat in CREDIT_AMOUNT_PATTERNS:
        m = pat.search(amount_zone)
        if m:
            raw_digits = re.sub(r"[^\d]", "", m.group(1))
            if raw_digits:
                amount_vnd = int(raw_digits)
                break
    if amount_vnd <= 0:
        return None
    # Extra safety: if debit marker exists in amount_zone AND no explicit '+' sign, reject
    if DEBIT_MARKER_RE.search(amount_zone) and not re.search(r"\+\s*[0-9]", amount_zone):
        return None
    ref_m = TX_REF_RE.search(body_text)
    if ref_m:
        ref_id = ref_m.group(1)
    else:
        seed = f"{msg_id}|{amount_vnd}|{memo_m.group(1).upper()}"
        ref_id = "mail_" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]
    return {
        "amount_vnd": amount_vnd,
        "memo": memo_m.group(1).strip(),
        "ref_id": ref_id,
    }


def post_webhook(secret: str, payload: dict) -> tuple[int, str]:
    req = urllib.request.Request(
        WEBHOOK_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-crai-webhook-secret": secret,
            "User-Agent": "crai-mail-pay/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except (OSError, HTTPException, ValueError) as e:
        return 0, str(e)


def poll_once(imap_host: str, imap_user: str, imap_pass: str, allowed_domains: tuple, seen: set, seen_list: list, seen_uids: set):
    M = imaplib.IMAP4_SSL(imap_host, 993, timeout=45)
    try:
        M.login(imap_user, imap_pass)
        status, _ = M.select("INBOX", readonly=True)
        if status != "OK":
            raise imaplib.IMAP4.error(f"SELECT INBOX returned {status}")
        # Search recent UIDs (yesterday..today) and ONLY fetch brand-new UIDs never inspected before!
        # Reduces Gmail IMAP bandwidth by 99.9% and prevents OVERQUOTA throttling.
        since_str = (datetime.date.today() - datetime.timedelta(days=1)).strftime("%d-%b-%Y")
        typ, data = M.uid("SEARCH", None, f'(SINCE "{since_str}")')
        if typ != "OK":
            raise imaplib.IMAP4.error(f"UID SEARCH returned {typ}")
        if not data or not data[0]:
            return
        uids = [u for u in data[0].split()[-2000:] if u not in seen_uids]
        if not uids:
            return
        secret = get_webhook_secret(load_env(ENV_PATH))
        for uid in uids:
            typ_h, hdr_data = M.uid("FETCH", uid, "(BODY.PEEK[HEADER.FIELDS (FROM)])")
            if typ_h == "OK" and hdr_data and isinstance(hdr_data[0], tuple):
                hdr_msg = email.message_from_bytes(hdr_data[0][1])
                from_preview = decode_header_str(hdr_msg.get("From", "")).lower()
                if allowed_domains and not any(dom in from_preview for dom in allowed_domains):
                    seen_uids.add(uid)
                    if len(seen_uids) > 2000:
                        seen_uids.clear()
                        seen_uids.add(uid)
                    continue
            typ2, msg_data = M.uid("FETCH", uid, "(RFC822)")
            if typ2 != "OK":
                print(f"[mail-pay] warn IMAP UID FETCH: {typ2}", flush=True)
                continue
            if not msg_data or not isinstance(msg_data[0], tuple):
                continue
            seen_uids.add(uid)
            if len(seen_uids) > 2000:
                seen_uids.clear()
                seen_uids.add(uid)
            msg = email.message_from_bytes(msg_data[0][1])
            msg_id = str(msg.get("Message-ID") or uid.decode("ascii", "ignore")).strip()
            from_hdr = decode_header_str(msg.get("From", ""))
            auth_res = str(msg.get("Authentication-Results") or "")
            body_text = extract_text_from_message(msg)
            parsed = parse_bank_credit_email(from_hdr, auth_res, body_text, msg_id=msg_id, allowed_domains=allowed_domains)
            if not parsed:
                continue
            ref_id = parsed["ref_id"]
            if ref_id in seen:
                continue
            if not secret:
                print("[mail-pay] ERROR: webhookSecret missing in portal.json", flush=True)
                break
            code, resp = post_webhook(
                secret,
                {
                    "transferType": "in",
                    "transferAmount": parsed["amount_vnd"],
                    "currency": "VND",
                    "content": parsed["memo"],
                    "referenceCode": ref_id,
                },
            )
            print(f"[mail-pay] CREDIT ref={ref_id} amt={parsed['amount_vnd']} memo={parsed['memo']} -> HTTP {code} {resp[:160]}", flush=True)
            if code in (200, 201):
                seen.add(ref_id)
                seen_list.append(ref_id)
                save_seen(seen_list)
            else:
                seen_uids.discard(uid)
    finally:
        try:
            M.logout()
        except (imaplib.IMAP4.error, OSError) as e:
            print(f"[mail-pay] warn IMAP logout: {str(e)[:220]}", flush=True)


def main():
    env = load_env(ENV_PATH)
    imap_host = env.get("IMAP_HOST", "imap.gmail.com").strip()
    imap_user = env.get("IMAP_USER", "").strip()
    imap_pass = env.get("IMAP_APP_PASSWORD", "").replace(" ", "").strip()
    try:
        poll_sec = max(5, int(env.get("MAIL_POLL_SEC", "10") or "10"))
    except (TypeError, ValueError):
        poll_sec = 10
    extra = [x.strip().lower() for x in env.get("MAIL_ALLOWED_DOMAINS", "").split(",") if x.strip()]
    allowed_domains = tuple(extra) if extra else DEFAULT_ALLOWED_DOMAINS

    if not imap_user or not imap_pass:
        print("[mail-pay] IMAP_USER / IMAP_APP_PASSWORD not set in /opt/crai/.mailpay.env — sleeping 60s", flush=True)
        time.sleep(60)
        sys.exit(0)

    seen_list = load_seen()
    seen = set(seen_list)
    seen_uids = set()
    print(f"[mail-pay] watching {imap_user}@{imap_host} every {poll_sec}s (trusted domains: {len(allowed_domains)})", flush=True)

    err_count = 0
    while True:
        try:
            poll_once(imap_host, imap_user, imap_pass, allowed_domains, seen, seen_list, seen_uids)
            err_count = 0
        except (imaplib.IMAP4.error, OSError, HTTPException, MessageError, LookupError, ValueError) as e:
            err_count += 1
            print(f"[mail-pay] error #{err_count}: {str(e)[:220]}", flush=True)
            time.sleep(min(60, 5 * err_count))
            continue
        time.sleep(poll_sec)


if __name__ == "__main__":
    main()
