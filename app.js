(() => {
  const $ = (id) => document.getElementById(id)

  const state = {
    taskId: null,
    pollTimer: null,
    lastResult: null,
    charts: {
      vulnDist: null,
      severity: null,
      ports: null,
      attackRate: null
    }
  }

  const els = {
    targetUrl: $("targetUrl"),
    startBtn: $("startBtn"),
    scanState: $("scanState"),
    scanTask: $("scanTask"),
    scanProgress: $("scanProgress"),
    scanProgressBar: $("scanProgressBar"),
    scanError: $("scanError"),
    kpiEndpoints: $("kpiEndpoints"),
    kpiVulns: $("kpiVulns"),
    kpiHigh: $("kpiHigh"),
    kpiPorts: $("kpiPorts"),
    chartVulnDist: $("chartVulnDist"),
    chartSeverity: $("chartSeverity"),
    chartPorts: $("chartPorts"),
    chartAttackRate: $("chartAttackRate"),
    filterType: $("filterType"),
    filterSeverity: $("filterSeverity"),
    searchVulns: $("searchVulns"),
    vulnTbody: $("vulnTbody"),
    vulnCount: $("vulnCount"),
    netTbody: $("netTbody"),
    netCount: $("netCount"),
    hostTarget: $("hostTarget"),
    hostIp: $("hostIp"),
    hostDns: $("hostDns"),
    sslStatus: $("sslStatus"),
    fwStatus: $("fwStatus"),
    attackTbody: $("attackTbody"),
    insightTbody: $("insightTbody"),
    topAttack: $("topAttack"),
    leastAttack: $("leastAttack")
  }

  const setText = (el, text) => {
    if (!el) return
    el.textContent = text == null ? "" : String(text)
  }

  const clear = (el) => {
    if (!el) return
    while (el.firstChild) el.removeChild(el.firstChild)
  }

  const badge = (label, kind) => {
    const s = document.createElement("span")
    s.className = "badge " + kind
    s.textContent = label
    return s
  }

  const sevClass = (sev) => {
    if (sev === "High") return "badge--high"
    if (sev === "Medium") return "badge--medium"
    return "badge--low"
  }

  const safeNumber = (n, d = 0) => {
    const x = Number(n)
    return Number.isFinite(x) ? x : d
  }

  const normalizeUrl = (u) => {
    try {
      return new URL(u)
    } catch {
      return null
    }
  }

  const getInsightValue = (insights, issue) => {
    if (!Array.isArray(insights)) return ""
    for (const it of insights) {
      if (it && it.issue === issue) return it.evidence || ""
    }
    return ""
  }

  const updateStatus = (payload) => {
    const st = payload && payload.state ? payload.state : "PENDING"
    const p = safeNumber(payload && payload.progress, 0)
    const clamped = Math.max(0, Math.min(100, p))
    setText(els.scanState, st)
    setText(els.scanProgress, Math.round(clamped) + "%")
    if (els.scanProgressBar) els.scanProgressBar.value = clamped
  }

  const updateSummary = (summary) => {
    summary = summary || {}
    setText(els.kpiEndpoints, safeNumber(summary.total_endpoints, 0))
    setText(els.kpiVulns, safeNumber(summary.total_vulnerabilities, 0))
    setText(els.kpiHigh, safeNumber(summary.high_severity, 0))
    setText(els.kpiPorts, safeNumber(summary.open_ports, 0))
  }

  const updateHostPanels = (targetUrl, insights) => {
    const parsed = normalizeUrl(targetUrl)
    setText(els.hostTarget, parsed ? parsed.hostname : "-")
    const ip = getInsightValue(insights, "IP Address")
    const dns = getInsightValue(insights, "DNS Info")
    const tls = getInsightValue(insights, "SSL/TLS Status")
    const fw = getInsightValue(insights, "Firewall Detection")
    setText(els.hostIp, ip || "-")
    setText(els.hostDns, dns || "-")
    setText(els.sslStatus, tls || "-")
    setText(els.fwStatus, fw || "-")
  }

  const computeCounts = (items, key) => {
    const m = new Map()
    for (const it of items) {
      const k = it && it[key] ? String(it[key]) : "Unknown"
      m.set(k, (m.get(k) || 0) + 1)
    }
    return m
  }

  const upsertPie = (chartRefKey, canvasEl, labels, values, colors) => {
    if (!canvasEl) return
    if (state.charts[chartRefKey]) {
      state.charts[chartRefKey].data.labels = labels
      state.charts[chartRefKey].data.datasets[0].data = values
      state.charts[chartRefKey].data.datasets[0].backgroundColor = colors
      state.charts[chartRefKey].update()
      return
    }
    const ctx = canvasEl.getContext("2d")
    state.charts[chartRefKey] = new Chart(ctx, {
      type: "pie",
      data: {
        labels,
        datasets: [{
          data: values,
          backgroundColor: colors,
          borderColor: "rgba(48,54,61,.9)",
          borderWidth: 1
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { labels: { color: "#8b949e" } }
        }
      }
    })
  }

  const upsertBar = (chartRefKey, canvasEl, labels, values, colors) => {
    if (!canvasEl) return
    if (state.charts[chartRefKey]) {
      state.charts[chartRefKey].data.labels = labels
      state.charts[chartRefKey].data.datasets[0].data = values
      state.charts[chartRefKey].data.datasets[0].backgroundColor = colors
      state.charts[chartRefKey].update()
      return
    }
    const ctx = canvasEl.getContext("2d")
    state.charts[chartRefKey] = new Chart(ctx, {
      type: "bar",
      data: {
        labels,
        datasets: [{
          data: values,
          backgroundColor: colors,
          borderRadius: 10
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: { ticks: { color: "#8b949e" }, grid: { color: "rgba(48,54,61,.35)" } },
          y: { ticks: { color: "#8b949e" }, grid: { color: "rgba(48,54,61,.35)" }, beginAtZero: true }
        },
        plugins: {
          legend: { display: false }
        }
      }
    })
  }

  const updateCharts = (result) => {
    const vulns = Array.isArray(result && result.vulnerabilities) ? result.vulnerabilities : []
    const net = Array.isArray(result && result.network) ? result.network : []
    const attacks = Array.isArray(result && result.attack_stats) ? result.attack_stats : []

    const vMap = computeCounts(vulns, "type")
    const vLabels = Array.from(vMap.keys())
    const vValues = vLabels.map((k) => vMap.get(k) || 0)
    const vColors = vLabels.map((k, i) => {
      const palette = ["rgba(239,68,68,.85)", "rgba(245,158,11,.85)", "rgba(59,130,246,.85)", "rgba(34,197,94,.85)"]
      return palette[i % palette.length]
    })
    upsertPie("vulnDist", els.chartVulnDist, vLabels, vValues, vColors)

    const sevOrder = ["High", "Medium", "Low"]
    const sevMap = computeCounts(vulns, "severity")
    const sLabels = sevOrder
    const sValues = sLabels.map((k) => sevMap.get(k) || 0)
    const sColors = ["rgba(239,68,68,.85)", "rgba(245,158,11,.85)", "rgba(34,197,94,.85)"]
    upsertBar("severity", els.chartSeverity, sLabels, sValues, sColors)

    const pMap = computeCounts(net, "service")
    const pLabels = Array.from(pMap.keys())
    const pValues = pLabels.map((k) => pMap.get(k) || 0)
    const pColors = pLabels.map((k, i) => {
      const palette = ["rgba(59,130,246,.85)", "rgba(245,158,11,.85)", "rgba(34,197,94,.85)", "rgba(239,68,68,.75)"]
      return palette[i % palette.length]
    })
    upsertPie("ports", els.chartPorts, pLabels, pValues, pColors)

    const aLabels = attacks.map((a) => String(a.attack || ""))
    const aValues = attacks.map((a) => safeNumber(a.rate, 0))
    const aColors = aLabels.map((_, i) => {
      const palette = ["rgba(59,130,246,.85)", "rgba(245,158,11,.85)", "rgba(34,197,94,.85)", "rgba(239,68,68,.75)"]
      return palette[i % palette.length]
    })
    upsertBar("attackRate", els.chartAttackRate, aLabels, aValues, aColors)
  }

  const updateVulnFilters = (vulns) => {
    const types = new Set()
    for (const v of vulns) {
      if (v && v.type) types.add(String(v.type))
    }
    const existing = new Set()
    for (const opt of Array.from(els.filterType.options || [])) {
      if (opt.value) existing.add(opt.value)
    }
    for (const t of Array.from(types).sort()) {
      if (!existing.has(t)) {
        const o = document.createElement("option")
        o.value = t
        o.textContent = t
        els.filterType.appendChild(o)
      }
    }
  }

  const applyVulnFilter = (vulns) => {
    const type = els.filterType.value
    const sev = els.filterSeverity.value
    const q = (els.searchVulns.value || "").trim().toLowerCase()

    return vulns.filter((v) => {
      if (!v) return false
      if (type && v.type !== type) return false
      if (sev && v.severity !== sev) return false
      if (!q) return true
      const hay = [v.url, v.payload, v.type, v.severity].map((x) => (x == null ? "" : String(x))).join(" ").toLowerCase()
      return hay.includes(q)
    })
  }

  const updateVulnerabilities = (vulns) => {
    vulns = Array.isArray(vulns) ? vulns : []
    updateVulnFilters(vulns)
    const filtered = applyVulnFilter(vulns)

    setText(els.vulnCount, filtered.length ? "Showing " + filtered.length + " item(s)" : "")
    clear(els.vulnTbody)

    for (const v of filtered) {
      const tr = document.createElement("tr")

      const tdType = document.createElement("td")
      tdType.appendChild(badge(v.type || "-", "badge--low"))

      const tdUrl = document.createElement("td")
      tdUrl.textContent = v.url || "-"

      const tdPayload = document.createElement("td")
      tdPayload.textContent = v.payload || "-"

      const tdConf = document.createElement("td")
      tdConf.textContent = String(safeNumber(v.confidence, 0)) + "%"

      const tdSev = document.createElement("td")
      tdSev.appendChild(badge(v.severity || "Low", sevClass(v.severity)))

      tr.appendChild(tdType)
      tr.appendChild(tdUrl)
      tr.appendChild(tdPayload)
      tr.appendChild(tdConf)
      tr.appendChild(tdSev)
      els.vulnTbody.appendChild(tr)
    }
  }

  const updateNetwork = (findings) => {
    findings = Array.isArray(findings) ? findings : []
    setText(els.netCount, findings.length ? "Open: " + findings.length : "")
    clear(els.netTbody)

    for (const n of findings) {
      const tr = document.createElement("tr")

      const tdPort = document.createElement("td")
      tdPort.textContent = String(safeNumber(n.port, 0))

      const tdSvc = document.createElement("td")
      tdSvc.textContent = n.service || "-"

      const tdSt = document.createElement("td")
      tdSt.textContent = n.status || "-"

      const tdRisk = document.createElement("td")
      const r = n.risk || "Unknown"
      const cls = r === "High" ? "badge--high" : (r === "Moderate" || r === "Medium" ? "badge--medium" : (r === "Low" || r === "Secure" ? "badge--low" : "badge--low"))
      tdRisk.appendChild(badge(r, cls))

      tr.appendChild(tdPort)
      tr.appendChild(tdSvc)
      tr.appendChild(tdSt)
      tr.appendChild(tdRisk)
      els.netTbody.appendChild(tr)
    }
  }

  const updateAttackStats = (stats) => {
    stats = Array.isArray(stats) ? stats : []
    clear(els.attackTbody)

    let top = null
    let least = null

    for (const s of stats) {
      const tr = document.createElement("tr")

      const tdA = document.createElement("td")
      tdA.textContent = s.attack || "-"

      const tdAtt = document.createElement("td")
      tdAtt.textContent = String(safeNumber(s.attempts, 0))

      const tdSuc = document.createElement("td")
      tdSuc.textContent = String(safeNumber(s.success, 0))

      const tdRate = document.createElement("td")
      tdRate.textContent = String(safeNumber(s.rate, 0)) + "%"

      tr.appendChild(tdA)
      tr.appendChild(tdAtt)
      tr.appendChild(tdSuc)
      tr.appendChild(tdRate)
      els.attackTbody.appendChild(tr)

      const rate = safeNumber(s.rate, 0)
      if (!top || rate > safeNumber(top.rate, 0)) top = s
      if (!least || rate < safeNumber(least.rate, 0)) least = s
    }

    setText(els.topAttack, top ? (top.attack + " (" + safeNumber(top.rate, 0) + "%)") : "-")
    setText(els.leastAttack, least ? (least.attack + " (" + safeNumber(least.rate, 0) + "%)") : "-")
  }

  const updateResponseInsights = (insights) => {
    insights = Array.isArray(insights) ? insights : []
    clear(els.insightTbody)

    const limited = insights.slice(0, 200)
    for (const it of limited) {
      const tr = document.createElement("tr")
      const tdI = document.createElement("td")
      tdI.textContent = it.issue || "-"
      const tdE = document.createElement("td")
      tdE.textContent = it.endpoint || "-"
      const tdV = document.createElement("td")
      tdV.textContent = it.evidence || "-"
      tr.appendChild(tdI)
      tr.appendChild(tdE)
      tr.appendChild(tdV)
      els.insightTbody.appendChild(tr)
    }
  }

  const updateAll = (statusPayload) => {
    updateStatus(statusPayload)
    const result = statusPayload && statusPayload.result ? statusPayload.result : {}
    state.lastResult = result

    updateSummary(result.summary || {})
    updateVulnerabilities(result.vulnerabilities || [])
    updateNetwork(result.network || [])
    updateAttackStats(result.attack_stats || [])
    updateResponseInsights(result.insights || [])
    updateHostPanels(els.targetUrl.value || "", result.insights || [])
    updateCharts(result)
  }

  const setError = (msg) => {
    setText(els.scanError, msg || "")
  }

  const stopPolling = () => {
    if (state.pollTimer) {
      clearTimeout(state.pollTimer)
      state.pollTimer = null
    }
  }

  const pollOnce = async () => {
    if (!state.taskId) return
    try {
      const res = await fetch("/status/" + encodeURIComponent(state.taskId), { cache: "no-store" })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        setError(data.error || "status_error")
      } else {
        setError("")
        updateAll(data)
        const st = data.state
        if (st === "SUCCESS" || st === "FAILURE") {
          stopPolling()
          els.startBtn.disabled = false
        }
      }
    } catch {
      setError("network_error")
    }
    if (state.taskId && !state.pollTimer) {
      state.pollTimer = setTimeout(() => {
        state.pollTimer = null
        pollOnce()
      }, 2000)
    }
  }

  const startPolling = () => {
    stopPolling()
    state.pollTimer = null
    pollOnce()
  }

  const startScan = async () => {
    const raw = (els.targetUrl.value || "").trim()
    const parsed = normalizeUrl(raw)
    if (!parsed || (parsed.protocol !== "http:" && parsed.protocol !== "https:")) {
      setError("invalid_url")
      return
    }

    els.startBtn.disabled = true
    setError("")

    try {
      const res = await fetch("/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: parsed.toString() })
      })

      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        els.startBtn.disabled = false
        setError(data.error || "scan_error")
        return
      }

      state.taskId = data.task_id
      setText(els.scanTask, state.taskId ? "Task: " + state.taskId : "")
      updateAll({ state: "STARTED", progress: 1, result: state.lastResult || { summary: { total_endpoints: 0, total_vulnerabilities: 0, high_severity: 0, open_ports: 0 }, vulnerabilities: [], network: [], attack_stats: [], insights: [] } })
      startPolling()
    } catch {
      els.startBtn.disabled = false
      setError("network_error")
    }
  }

  const setupTabs = () => {
    const tabs = Array.from(document.querySelectorAll(".tab"))
    const panels = {
      overview: $("panel-overview"),
      vulnerabilities: $("panel-vulnerabilities"),
      network: $("panel-network"),
      insights: $("panel-insights")
    }

    const activate = (name) => {
      for (const t of tabs) {
        const tn = t.getAttribute("data-tab")
        if (tn === name) t.classList.add("tab--active")
        else t.classList.remove("tab--active")
      }
      for (const [k, p] of Object.entries(panels)) {
        if (!p) continue
        if (k === name) p.classList.add("is-active")
        else p.classList.remove("is-active")
      }
    }

    for (const t of tabs) {
      t.addEventListener("click", () => activate(t.getAttribute("data-tab")))
    }
  }

  const init = () => {
    setupTabs()
    els.startBtn.addEventListener("click", startScan)
    els.targetUrl.addEventListener("keydown", (e) => {
      if (e.key === "Enter") startScan()
    })
    els.filterType.addEventListener("change", () => updateVulnerabilities((state.lastResult && state.lastResult.vulnerabilities) || []))
    els.filterSeverity.addEventListener("change", () => updateVulnerabilities((state.lastResult && state.lastResult.vulnerabilities) || []))
    els.searchVulns.addEventListener("input", () => updateVulnerabilities((state.lastResult && state.lastResult.vulnerabilities) || []))

    updateAll({
      state: "IDLE",
      progress: 0,
      result: {
        summary: { total_endpoints: 0, total_vulnerabilities: 0, high_severity: 0, open_ports: 0 },
        vulnerabilities: [],
        network: [],
        attack_stats: [],
        insights: []
      }
    })
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init)
  } else {
    init()
  }
})()
