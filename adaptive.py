import asyncio
import secrets
import time
from urllib.parse import urljoin, urlsplit

import aiohttp

from scanner import config
from scanner.engine import analyzer, attacks, crawler, network, scoring
from scanner.engine.budget import Budget


def _attack_rate(s, f):
    return float(s) / float(s + f + 1)


def _build_attack_stats(stats, order):
    out = []
    for attack_id in order:
        st = stats.get(attack_id) or {}
        a = int(st.get("attempts") or 0)
        s = int(st.get("success") or 0)
        f = int(st.get("fail") or 0)
        r = _attack_rate(s, f)
        out.append({"attack": st.get("type") or attack_id, "attempts": a, "success": s, "rate": int(round(r * 100))})
    return out


def _update(task, progress, result):
    if task is None:
        return
    task.update_state(state="STARTED", meta=config.new_task_meta(progress, result=result))


def run(url, task=None):
    return asyncio.run(_run_async(url, task))


def _trace_config():
    tc = aiohttp.TraceConfig()

    async def dns_start(session, trace_config_ctx, params):
        ctx = getattr(trace_config_ctx, "trace_request_ctx", None)
        if isinstance(ctx, dict):
            ctx["dns_start"] = time.perf_counter()

    async def dns_end(session, trace_config_ctx, params):
        ctx = getattr(trace_config_ctx, "trace_request_ctx", None)
        if isinstance(ctx, dict):
            ctx["dns_end"] = time.perf_counter()

    async def conn_start(session, trace_config_ctx, params):
        ctx = getattr(trace_config_ctx, "trace_request_ctx", None)
        if isinstance(ctx, dict):
            ctx["conn_start"] = time.perf_counter()

    async def conn_end(session, trace_config_ctx, params):
        ctx = getattr(trace_config_ctx, "trace_request_ctx", None)
        if isinstance(ctx, dict):
            ctx["conn_end"] = time.perf_counter()

    tc.on_dns_resolvehost_start.append(dns_start)
    tc.on_dns_resolvehost_end.append(dns_end)
    tc.on_connection_create_start.append(conn_start)
    tc.on_connection_create_end.append(conn_end)

    return tc


async def _run_async(url, task):
    result = config.new_result()
    _update(task, 1, result)

    budget = Budget(config.MAX_TOTAL_REQUESTS, config.MAX_ENDPOINTS_TESTED)

    start_parts = urlsplit(url)
    host = start_parts.hostname or ""
    if not network.host_allowed(host):
        return config.new_task_meta(100, result=result)

    timeout = aiohttp.ClientTimeout(total=config.TIMEOUT)
    headers = {"User-Agent": config.USER_AGENT, "Accept": "text/html,application/json;q=0.9,*/*;q=0.8"}

    async with aiohttp.ClientSession(timeout=timeout, headers=headers, trace_configs=[_trace_config()]) as session:
        session._nexscan_budget = budget

        crawl_data = await crawler.crawl(url, session=session, budget=budget)
        endpoints_all = list(crawl_data.get("endpoints") or [])
        base = crawl_data.get("base") or ""
        base_netloc = crawl_data.get("netloc") or ""

        discovered = int(len(endpoints_all))
        planned = discovered
        if int(config.MAX_ENDPOINTS_TESTED) > 0:
            planned = min(planned, int(config.MAX_ENDPOINTS_TESTED))
        result["summary"]["total_endpoints"] = int(planned)
        _update(task, 10, result)

        insights = []
        host_info = network.get_host_info(host)
        if host_info.get("ip_address"):
            insights.append({"issue": "IP Address", "endpoint": host, "evidence": host_info.get("ip_address")})
        if host_info.get("dns_info"):
            insights.append({"issue": "DNS Info", "endpoint": host, "evidence": host_info.get("dns_info")})

        if discovered != planned:
            insights.append({"issue": "Discovery Stats", "endpoint": host, "evidence": "discovered=" + str(discovered) + " tested_cap=" + str(planned)})

        net_findings = await network.scan(host)
        result["network"] = list(net_findings)
        result["summary"]["open_ports"] = int(len(net_findings))

        tls = await network.tls_status(host)
        if tls:
            insights.append({"issue": "SSL/TLS Status", "endpoint": host, "evidence": tls})

        tlsd = await network.tls_details(host)
        if tlsd and tlsd != "Unknown":
            insights.append({"issue": "TLS Certificate", "endpoint": host, "evidence": tlsd})

        h2h = await network.http_to_https_behavior(host)
        if h2h and h2h != "Unknown":
            insights.append({"issue": "HTTP→HTTPS", "endpoint": host, "evidence": h2h})
        fw = "No firewall detected" if len(net_findings) > 0 else "Inconclusive"
        insights.append({"issue": "Firewall Detection", "endpoint": host, "evidence": fw})

        _update(task, 20, result)

        token = secrets.token_urlsafe(8)
        defs = attacks.build(token, enable_post=bool(config.ENABLE_POST_VARIANTS))
        order = [d["id"] for d in defs]
        by_id = {d["id"]: d for d in defs}
        stats = {d["id"]: {"type": d["type"], "attempts": 0, "success": 0, "fail": 0} for d in defs}

        vulns = []
        header_vuln_seen = set()
        trace_seen = set()

        header_issue_map = {
            "CSP Missing": {"type": "Security Headers", "severity": "Medium", "confidence": 70},
            "NoSniff Missing": {"type": "Security Headers", "severity": "Low", "confidence": 65},
            "Clickjacking Guard Missing": {"type": "Security Headers", "severity": "Low", "confidence": 65},
        }

        total_steps = max(1, int(planned))

        budget_notice = False

        processed = 0

        for ep in endpoints_all:
            if not budget.allow_endpoint():
                break
            idx = processed
            processed += 1
            full = urljoin(base + "/", ep.lstrip("/"))
            baseline = await analyzer.fetch(session, full, base_netloc)

            if ep not in trace_seen:
                trace_seen.add(ep)
                tr = baseline.get("trace") or {}
                if isinstance(tr, dict) and tr:
                    ev = (
                        "dns_ms="
                        + str(tr.get("dns_ms") or 0)
                        + " connect_ms="
                        + str(tr.get("connect_ms") or 0)
                        + " tls_ms="
                        + str(tr.get("tls_ms") or 0)
                        + " ttfb_ms="
                        + str(tr.get("ttfb_ms") or 0)
                        + " total_ms="
                        + str(tr.get("total_ms") or 0)
                        + " peer="
                        + str(tr.get("peer") or "")
                        + " redirects="
                        + str(tr.get("redirects") or 0)
                        + " final_url="
                        + str(tr.get("final_url") or "")
                    )
                    insights.append({"issue": "Request Trace", "endpoint": ep, "evidence": scoring.clip(ev)})

            if budget.stop_reason and not budget_notice:
                budget_notice = True
                insights.append(
                    {
                        "issue": "Budget Exhausted",
                        "endpoint": host,
                        "evidence": "reason="
                        + str(budget.stop_reason)
                        + " requests="
                        + str(budget.total_requests)
                        + " max="
                        + str(budget.max_total_requests)
                        + " endpoints_tested="
                        + str(budget.endpoints_tested)
                        + " max_endpoints="
                        + str(budget.max_endpoints_tested),
                    }
                )
                break

            for ins in analyzer.response_insights(ep, baseline):
                insights.append(ins)
                hi = header_issue_map.get(ins.get("issue"))
                if hi:
                    k = (ins.get("issue") or "", ep)
                    if k not in header_vuln_seen:
                        header_vuln_seen.add(k)
                        vulns.append(
                            {
                                "type": hi["type"],
                                "url": ep,
                                "payload": ins.get("issue") or "Header issue",
                                "confidence": int(hi["confidence"]),
                                "severity": hi["severity"],
                                "evidence": scoring.clip(ins.get("evidence") or ""),
                            }
                        )

            for attack_id in list(order):
                ad = by_id.get(attack_id)
                if not ad:
                    continue
                mutated = ad["apply"](full)
                method = "GET"
                extra_headers = None
                data = None
                m_url = mutated
                if isinstance(mutated, dict):
                    m_url = mutated.get("url") or full
                    method = mutated.get("method") or "GET"
                    extra_headers = mutated.get("headers")
                    data = mutated.get("data")
                attacked = await analyzer.fetch(session, m_url, base_netloc, method=method, headers=extra_headers, data=data)

                if budget.stop_reason and not budget_notice:
                    budget_notice = True
                    insights.append(
                        {
                            "issue": "Budget Exhausted",
                            "endpoint": host,
                            "evidence": "reason="
                            + str(budget.stop_reason)
                            + " requests="
                            + str(budget.total_requests)
                            + " max="
                            + str(budget.max_total_requests)
                            + " endpoints_tested="
                            + str(budget.endpoints_tested)
                            + " max_endpoints="
                            + str(budget.max_endpoints_tested),
                        }
                    )
                    break
                sig = analyzer.compare(baseline, attacked, "nexscan_" + token)
                conf, sev = scoring.score(sig)

                st = stats[attack_id]
                st["attempts"] += 1

                if conf >= 60:
                    st["success"] += 1
                    vulns.append(
                        {
                            "type": ad["type"],
                            "url": ep,
                            "payload": ad["payload"],
                            "confidence": int(conf),
                            "severity": sev,
                            "evidence": scoring.evidence_from(sig),
                        }
                    )
                else:
                    st["fail"] += 1

            if budget.stop_reason:
                break

            order.sort(key=lambda k: _attack_rate(stats[k]["success"], stats[k]["fail"]), reverse=True)

            progress = 20 + int(round(75.0 * float(idx + 1) / float(total_steps)))
            result["vulnerabilities"] = vulns
            result["insights"] = insights
            result["attack_stats"] = _build_attack_stats(stats, order)
            result["summary"]["total_vulnerabilities"] = int(len(vulns))
            result["summary"]["high_severity"] = int(sum(1 for v in vulns if v.get("severity") == "High"))
            _update(task, progress, result)

        result["summary"]["total_endpoints"] = int(processed)
        result["vulnerabilities"] = vulns
        result["insights"] = insights
        result["attack_stats"] = _build_attack_stats(stats, order)
        result["summary"]["total_vulnerabilities"] = int(len(vulns))
        result["summary"]["high_severity"] = int(sum(1 for v in vulns if v.get("severity") == "High"))

    return config.new_task_meta(100, result=result)
