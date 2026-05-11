import asyncio
import time
from urllib.parse import urljoin, urlsplit

import aiohttp

from scanner import config
from scanner.engine import scoring
from scanner.engine.network import host_allowed

_redirect_codes = {301, 302, 303, 307, 308}


def _header_subset(headers):
    keep = {
        "content-type",
        "set-cookie",
        "server",
        "x-powered-by",
        "content-security-policy",
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    }
    out = {}
    for k, v in headers.items():
        lk = str(k).lower()
        if lk in keep:
            out[lk] = str(v)
    return out


def _same_origin(base_netloc, url):
    try:
        return urlsplit(url).netloc == base_netloc
    except Exception:
        return False


async def fetch(session, url, base_netloc, method="GET", headers=None, data=None):
    if not _same_origin(base_netloc, url):
        return {
            "status": 0,
            "headers": {},
            "length": 0,
            "content_type": "",
            "body_sample": "",
            "url": url,
            "redirects": 0,
            "trace": {},
        }

    host = urlsplit(url).hostname or ""
    if not host_allowed(host):
        return {
            "status": 0,
            "headers": {},
            "length": 0,
            "content_type": "",
            "body_sample": "",
            "url": url,
            "redirects": 0,
            "trace": {},
        }

    budget = None
    try:
        budget = session._nexscan_budget
    except Exception:
        budget = None

    current = url
    redirects = 0

    while True:
        try:
            if budget is not None and not budget.allow_request():
                return {
                    "status": 0,
                    "headers": {},
                    "length": 0,
                    "content_type": "",
                    "body_sample": "",
                    "url": current,
                    "redirects": int(redirects),
                    "trace": {"blocked": "budget"},
                }

            trace_ctx = {}
            t0 = time.perf_counter()
            req_headers = headers if isinstance(headers, dict) else None
            async with session.request(
                method,
                current,
                allow_redirects=False,
                headers=req_headers,
                data=data,
                trace_request_ctx=trace_ctx,
            ) as resp:
                t_headers = time.perf_counter()
                ct = str(resp.headers.get("Content-Type") or "")
                data = await resp.content.read(int(config.MAX_RESPONSE_BYTES))
                t_body = time.perf_counter()

                charset = resp.charset or "utf-8"
                try:
                    text = data.decode(charset, errors="ignore")
                except Exception:
                    text = data.decode("utf-8", errors="ignore")
                sample = scoring.clip(text[: int(config.EVIDENCE_MAX_LEN) * 6])

                peer = ""
                try:
                    conn = getattr(resp, "connection", None)
                    tr = getattr(conn, "transport", None) if conn else None
                    pn = tr.get_extra_info("peername") if tr else None
                    if pn and isinstance(pn, tuple) and pn[0]:
                        peer = str(pn[0]) + ":" + str(pn[1] if len(pn) > 1 else "")
                except Exception:
                    peer = ""

                dns_ms = 0
                connect_ms = 0
                try:
                    ds = trace_ctx.get("dns_start")
                    de = trace_ctx.get("dns_end")
                    if ds and de and de >= ds:
                        dns_ms = int(round((de - ds) * 1000.0))
                except Exception:
                    dns_ms = 0
                try:
                    cs = trace_ctx.get("conn_start")
                    ce = trace_ctx.get("conn_end")
                    if cs and ce and ce >= cs:
                        connect_ms = int(round((ce - cs) * 1000.0))
                except Exception:
                    connect_ms = 0

                tls_ms = connect_ms if urlsplit(current).scheme == "https" else 0

                trace_obj = {
                    "ttfb_ms": int(round((t_headers - t0) * 1000.0)),
                    "total_ms": int(round((t_body - t0) * 1000.0)),
                    "dns_ms": int(dns_ms),
                    "connect_ms": int(connect_ms),
                    "tls_ms": int(tls_ms),
                    "peer": peer,
                    "final_url": current,
                    "redirects": int(redirects),
                }

                snap = {
                    "url": current,
                    "status": int(resp.status),
                    "headers": _header_subset(resp.headers),
                    "length": int(len(data)),
                    "content_type": ct,
                    "body_sample": sample,
                    "redirects": int(redirects),
                    "trace": trace_obj,
                }

                if method != "GET":
                    return snap

                if resp.status in _redirect_codes and redirects < int(config.MAX_REDIRECTS):
                    loc = resp.headers.get("Location")
                    if not loc:
                        return snap
                    nxt = urljoin(current, loc)
                    if not _same_origin(base_netloc, nxt):
                        return snap
                    current = nxt
                    redirects += 1
                    continue

                return snap

        except asyncio.TimeoutError:
            return {
                "status": 0,
                "headers": {},
                "length": 0,
                "content_type": "",
                "body_sample": "",
                "url": current,
                "redirects": int(redirects),
                "trace": {"blocked": "timeout"},
            }
        except Exception:
            return {
                "status": 0,
                "headers": {},
                "length": 0,
                "content_type": "",
                "body_sample": "",
                "url": current,
                "redirects": int(redirects),
                "trace": {"blocked": "error"},
            }


def response_insights(endpoint, snapshot):
    headers = snapshot.get("headers") or {}
    out = []

    csp = headers.get("content-security-policy")
    if not csp:
        out.append({"issue": "CSP Missing", "endpoint": endpoint, "evidence": "Content-Security-Policy header not present"})

    nosniff = headers.get("x-content-type-options")
    if not nosniff:
        out.append({"issue": "NoSniff Missing", "endpoint": endpoint, "evidence": "X-Content-Type-Options header not present"})

    xfo = headers.get("x-frame-options")
    if not xfo:
        out.append({"issue": "Clickjacking Guard Missing", "endpoint": endpoint, "evidence": "X-Frame-Options header not present"})

    sc = headers.get("set-cookie")
    if sc:
        low = sc.lower()
        if "httponly" not in low:
            out.append({"issue": "HttpOnly Missing", "endpoint": endpoint, "evidence": "Set-Cookie missing HttpOnly"})
        if "secure" not in low:
            out.append({"issue": "Secure Cookie Missing", "endpoint": endpoint, "evidence": "Set-Cookie missing Secure"})

    return out


def compare(baseline, attacked, token):
    b_len = int(baseline.get("length") or 0)
    a_len = int(attacked.get("length") or 0)
    diff = abs(a_len - b_len)
    length_diff = diff > max(120, int((b_len + 1) * 0.3))

    a_body = attacked.get("body_sample") or ""
    b_hdr = baseline.get("headers") or {}

    sensitive_hits = scoring.detect_sensitive(a_body)

    header_misconfig = False
    if not b_hdr.get("content-security-policy"):
        header_misconfig = True
    if not b_hdr.get("x-content-type-options"):
        header_misconfig = True
    if not b_hdr.get("x-frame-options"):
        header_misconfig = True

    return {
        "length_diff": bool(length_diff),
        "error": bool(scoring.detect_errors(a_body)),
        "reflection": bool(token and token in a_body),
        "sensitive": bool(sensitive_hits),
        "header_misconfig": bool(header_misconfig),
    }
