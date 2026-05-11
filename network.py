import asyncio
import ipaddress
import socket
import ssl
import datetime

from scanner import config


def _is_disallowed_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except Exception:
        return True
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    return False


def _resolve_ips(hostname):
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except Exception:
        return []
    ips = set()
    for _, _, _, _, sockaddr in infos:
        if sockaddr and isinstance(sockaddr, tuple) and sockaddr[0]:
            ips.add(sockaddr[0])
    return list(ips)


def host_allowed(hostname):
    if config.ALLOW_PRIVATE_TARGETS:
        return True
    if not hostname:
        return False
    ip_literal = None
    try:
        ip_literal = str(ipaddress.ip_address(hostname))
    except Exception:
        ip_literal = None
    ips = [ip_literal] if ip_literal else _resolve_ips(hostname)
    if not ips:
        return False
    for ip in ips:
        if _is_disallowed_ip(ip):
            return False
    return True


def get_host_info(hostname):
    ips = _resolve_ips(hostname) if hostname else []
    return {
        "ip_address": ips[0] if ips else "",
        "dns_info": ", ".join(ips) if ips else "",
    }


async def tls_status(hostname):
    if not host_allowed(hostname):
        return "Blocked"
    if not hostname:
        return "Unknown"
    ctx = ssl.create_default_context()
    try:
        conn = asyncio.open_connection(hostname, 443, ssl=ctx, server_hostname=hostname)
        reader, writer = await asyncio.wait_for(conn, timeout=config.TIMEOUT)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return "Valid Certificate"
    except ssl.SSLCertVerificationError:
        return "Invalid Certificate"
    except Exception:
        return "Unknown"


def _cert_cn(name_seq):
    try:
        for part in name_seq:
            if isinstance(part, tuple):
                for kv in part:
                    if isinstance(kv, tuple) and len(kv) >= 2 and str(kv[0]).lower() == "commonname":
                        return str(kv[1])
    except Exception:
        return ""
    return ""


async def tls_details(hostname):
    if not host_allowed(hostname):
        return "Blocked"
    if not hostname:
        return "Unknown"
    ctx = ssl.create_default_context()
    try:
        conn = asyncio.open_connection(hostname, 443, ssl=ctx, server_hostname=hostname)
        reader, writer = await asyncio.wait_for(conn, timeout=config.TIMEOUT)
        ssl_obj = writer.get_extra_info("ssl_object")
        cert = ssl_obj.getpeercert() if ssl_obj else {}
        tls_v = ssl_obj.version() if ssl_obj else ""
        cipher = ssl_obj.cipher() if ssl_obj else None

        issuer = _cert_cn(cert.get("issuer") or [])
        subject = _cert_cn(cert.get("subject") or [])

        not_after = str(cert.get("notAfter") or "")
        exp_days = ""
        if not_after:
            try:
                dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                now = datetime.datetime.utcnow()
                exp_days = str(int((dt - now).total_seconds() // 86400))
            except Exception:
                exp_days = ""

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        c = ""
        try:
            if cipher and isinstance(cipher, tuple) and cipher[0]:
                c = str(cipher[0])
        except Exception:
            c = ""

        out = "tls=" + str(tls_v or "")
        if c:
            out += " cipher=" + c
        if issuer:
            out += " issuer=" + issuer
        if subject:
            out += " subject=" + subject
        if exp_days:
            out += " expires_in_days=" + exp_days
        return out

    except ssl.SSLCertVerificationError:
        return "Invalid Certificate"
    except Exception:
        return "Unknown"


async def http_to_https_behavior(hostname):
    if not host_allowed(hostname):
        return "Blocked"
    if not hostname:
        return "Unknown"
    try:
        conn = asyncio.open_connection(hostname, 80)
        reader, writer = await asyncio.wait_for(conn, timeout=config.TIMEOUT)
        req = "HEAD / HTTP/1.1\r\nHost: " + hostname + "\r\nConnection: close\r\n\r\n"
        writer.write(req.encode("utf-8", errors="ignore"))
        await writer.drain()
        data = await asyncio.wait_for(reader.read(2048), timeout=config.TIMEOUT)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        text = ""
        try:
            text = data.decode("utf-8", errors="ignore")
        except Exception:
            text = ""
        if not text:
            return "No response"

        lines = text.split("\r\n")
        status = lines[0].strip() if lines else ""
        loc = ""
        for ln in lines[1:]:
            if ln.lower().startswith("location:"):
                loc = ln.split(":", 1)[1].strip()
                break
        if loc:
            if loc.lower().startswith("https://"):
                return "Redirects to HTTPS location=" + loc
            return "Redirect location=" + loc
        return "Status " + status
    except Exception:
        return "Unknown"


async def _probe_port(hostname, port, sem):
    async with sem:
        try:
            conn = asyncio.open_connection(hostname, port)
            reader, writer = await asyncio.wait_for(conn, timeout=config.TIMEOUT)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True
        except Exception:
            return False


async def scan(hostname):
    if not host_allowed(hostname):
        return []

    sem = asyncio.Semaphore(min(32, max(1, int(config.MAX_PAGES))))
    tasks = [asyncio.create_task(_probe_port(hostname, port, sem)) for port in config.PORTS]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    findings = []
    for port, ok in zip(config.PORTS, results):
        if ok is True:
            findings.append(
                {
                    "port": int(port),
                    "service": config.NETWORK_SERVICE_NAMES.get(int(port), "Unknown"),
                    "status": "Open",
                    "risk": config.NETWORK_RISK_LEVELS.get(int(port), "Unknown"),
                }
            )

    return findings
