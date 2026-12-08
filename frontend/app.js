/* CloudGuard IDS Terminal NOC Frontend */

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function toast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.toggle("error", isError);
  el.classList.remove("hidden");
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.add("hidden"), 3200);
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(path, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

const soc = {
  autoPoll: true,
  pollTimer: null,
  lastData: null,

  init() {
    this.refresh();
    this.startPoll();
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") this.closeAlertModal();
    });
  },

  startPoll() {
    clearInterval(this.pollTimer);
    if (this.autoPoll) {
      this.pollTimer = setInterval(() => this.refresh(), 5000);
    }
  },

  toggleAutoPoll() {
    this.autoPoll = !this.autoPoll;
    const btn = document.getElementById("autoPollBtn");
    btn.textContent = this.autoPoll ? "POLL: 5s ON" : "POLL: PAUSED";
    this.startPoll();
    toast(this.autoPoll ? "Auto-polling resumed (5s)." : "Auto-polling paused.");
  },

  async refresh() {
    const params = new URLSearchParams({
      status: document.getElementById("alertStatusFilter").value,
      severity: document.getElementById("alertSeverityFilter").value,
      log_group: document.getElementById("logGroupFilter").value,
      q: document.getElementById("logSearch").value.trim(),
    });
    try {
      const data = await api(`/api/dashboard?${params.toString()}`);
      this.lastData = data;
      document.getElementById("lastSyncTime").textContent = new Date().toISOString().slice(11, 19) + "Z";
      this.renderHeader(data.stats);
      this.renderLogGroupSidebar(data.stats.log_group_counts || {});
      this.renderKpis(data.stats);
      this.renderPulseChart(data.logs);
      this.renderSeverityBars(data.stats.severity_breakdown);
      this.renderTopAttackers(data.stats.top_attackers, data.blocked_ips);
      this.renderAlerts(data.alerts);
      this.renderBlocklist(data.blocked_ips);
      this.renderNotifications(data.notifications);
      this.renderLogs(data.logs);
    } catch (err) {
      toast(err.message, true);
    }
  },

  renderHeader(stats) {
    document.getElementById("ec2Badge").textContent = `EC2: ${stats.ec2_instance_id} (${stats.mode})`;
    const alarmEl = document.getElementById("alarmBadge");
    const isAlarm = stats.alarm_state === "ALARM";
    alarmEl.textContent = `CW_ALARM: ${stats.alarm_state}`;
    alarmEl.className = `pill ${isAlarm ? "pill-alarm" : "pill-ok"}`;
  },

  renderLogGroupSidebar(counts) {
    const groups = [
      "/ec2/prod/auth.log",
      "/ec2/prod/nginx-access.log",
      "/aws/cloudtrail/security",
    ];
    document.getElementById("logGroupSidebar").innerHTML = groups
      .map(
        (g) => `
        <button class="btn btn-outline btn-sm flex-between" style="width:100%; text-transform:none"
          onclick="document.getElementById('logGroupFilter').value='${g}'; soc.refresh();">
          <span style="overflow:hidden; text-overflow:ellipsis">${esc(g)}</span>
          <span class="pill pill-info">${counts[g] || 0}</span>
        </button>`
      )
      .join("");
  },

  renderKpis(s) {
    document.getElementById("sec-kpis").innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">CloudWatch Events</div>
        <div class="kpi-value">${s.total_logs}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Open Threat Alerts</div>
        <div class="kpi-value ${s.open_alerts > 0 ? "danger" : "ok"}">${s.open_alerts}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Critical Incidents</div>
        <div class="kpi-value ${s.critical_alerts > 0 ? "danger" : "ok"}">${s.critical_alerts}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Blocked IPs (EC2 SG)</div>
        <div class="kpi-value">${s.blocked_ips_count}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Failed SSH Logins</div>
        <div class="kpi-value">${Math.round(s.metrics_totals.FailedSSHLogins || 0)}</div>
      </div>
    `;
  },

  renderPulseChart(logs) {
    const el = document.getElementById("pulseChart");
    const recent = [...logs].slice(0, 24).reverse();
    if (!recent.length) {
      el.innerHTML = `<div class="muted" style="font-size:11px">Awaiting log telemetry...</div>`;
      return;
    }
    const barW = 10;
    const gap = 4;
    const w = recent.length * (barW + gap);
    const h = 56;
    const bars = recent
      .map((l, idx) => {
        const isThreat = l.event_type === "THREAT";
        const barH = isThreat ? Math.max(18, Math.round((l.threat_score / 100) * (h - 6))) : 14;
        const fill = isThreat ? (l.threat_score >= 85 ? "#f87171" : "#facc15") : "#4ade80";
        const x = idx * (barW + gap);
        const y = h - barH;
        return `<rect x="${x}" y="${y}" width="${barW}" height="${barH}" rx="1" fill="${fill}" opacity="0.9">
          <title>${esc(l.iso_time)} | ${esc(l.source_ip)} | ${esc(l.event_type)} (${l.threat_score})</title>
        </rect>`;
      })
      .join("");

    el.innerHTML = `
      <div class="flex-between" style="font-size:11px; margin-bottom:4px">
        <span class="muted">LAST ${recent.length} EVENTS</span>
        <span><span style="color:#4ade80">&block;</span> NORMAL &nbsp;<span style="color:#facc15">&block;</span> HIGH &nbsp;<span style="color:#f87171">&block;</span> CRIT</span>
      </div>
      <svg viewBox="0 0 ${Math.max(w, 100)} ${h}" width="100%" height="${h}" preserveAspectRatio="none">${bars}</svg>
    `;
  },

  renderSeverityBars(breakdown) {
    const total = Math.max(1, Object.values(breakdown).reduce((a, b) => a + b, 0));
    const colors = {
      CRITICAL: "var(--red)",
      HIGH: "var(--amber)",
      MEDIUM: "var(--cyan)",
      LOW: "var(--muted)",
    };
    document.getElementById("severityBars").innerHTML = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
      .map((sev) => {
        const count = breakdown[sev] || 0;
        const pct = Math.round((count / total) * 100);
        return `
          <div class="bar-row">
            <div class="flex-between" style="font-size:11px">
              <span>${sev}</span>
              <strong>${count} (${pct}%)</strong>
            </div>
            <div class="bar-track">
              <div class="bar-fill" style="width:${pct}%; background:${colors[sev]}"></div>
            </div>
          </div>`;
      })
      .join("");
  },

  renderTopAttackers(attackers, blockedIps) {
    const el = document.getElementById("topAttackers");
    if (!attackers.length) {
      el.innerHTML = `<div class="muted" style="font-size:12px">No attacker IPs recorded yet.</div>`;
      return;
    }
    const blockedSet = new Set(blockedIps.map((b) => b.ip));
    el.innerHTML = attackers
      .map(
        (a) => `
        <div class="list-item flex-between">
          <div>
            <strong>${esc(a.source_ip)}</strong>
            <div class="muted" style="font-size:11px">${a.alert_count} alert(s) &middot; Peak ${a.max_score}/100</div>
          </div>
          ${
            blockedSet.has(a.source_ip)
              ? `<span class="pill pill-alarm">BLOCKED</span>`
              : `<button class="btn btn-danger btn-sm" onclick="soc.blockIp('${esc(a.source_ip)}', 'Blocked from Top Attackers')">BLOCK</button>`
          }
        </div>`
      )
      .join("");
  },

  renderAlerts(alerts) {
    const body = document.getElementById("alertsBody");
    if (!alerts.length) {
      body.innerHTML = `<tr><td colspan="8" class="muted">No matching threat alerts.</td></tr>`;
      return;
    }
    body.innerHTML = alerts
      .map(
        (a) => `
        <tr>
          <td>
            <button class="btn btn-outline btn-sm" onclick="soc.inspectAlert('${esc(a.alert_id)}')">${esc(a.alert_id)}</button>
            <div class="muted" style="font-size:10px; margin-top:3px">${esc(a.created_at)}</div>
          </td>
          <td><span class="pill pill-${esc(a.severity)}">${esc(a.severity)} (${a.threat_score})</span></td>
          <td><strong>${esc(a.title)}</strong><div class="muted" style="font-size:11px">${esc(a.rule_id)}</div></td>
          <td><span class="pill pill-info">${esc(a.mitre_id)}</span></td>
          <td><strong>${esc(a.source_ip)}</strong></td>
          <td class="evidence-cell">${esc(a.evidence)}</td>
          <td><span class="pill ${a.status === "RESOLVED" ? "pill-ok" : a.status === "OPEN" ? "pill-alarm" : "pill-HIGH"}">${esc(a.status)}</span></td>
          <td>
            <div style="display:flex; gap:5px; flex-wrap:wrap">
              ${a.status === "OPEN" ? `<button class="btn btn-outline btn-sm" onclick="soc.setAlertStatus('${esc(a.alert_id)}', 'ACKNOWLEDGED')">ACK</button>` : ""}
              ${a.status !== "RESOLVED" ? `<button class="btn btn-success btn-sm" onclick="soc.setAlertStatus('${esc(a.alert_id)}', 'RESOLVED')">RESOLVE</button>` : ""}
              ${a.source_ip !== "-" ? `<button class="btn btn-danger btn-sm" onclick="soc.blockIp('${esc(a.source_ip)}', '${esc(a.rule_id)}')">BLOCK</button>` : ""}
            </div>
          </td>
        </tr>`
      )
      .join("");
  },

  inspectAlert(alertId) {
    if (!this.lastData) return;
    const alert = this.lastData.alerts.find((a) => a.alert_id === alertId);
    if (!alert) return;
    document.getElementById("modalTitle").textContent = `INCIDENT // ${alert.alert_id}`;
    document.getElementById("modalBody").innerHTML = `
      <div class="flex-between">
        <span class="pill pill-${esc(alert.severity)}">${esc(alert.severity)} &bull; SCORE ${alert.threat_score}/100</span>
        <span class="pill pill-info">MITRE ATT&amp;CK: ${esc(alert.mitre_id)}</span>
        <span class="pill">${esc(alert.status)}</span>
      </div>
      <div><strong>Rule:</strong> ${esc(alert.rule_id)} &mdash; ${esc(alert.title)}</div>
      <div class="muted" style="font-size:12px">Source IP: <strong>${esc(alert.source_ip)}</strong> | Log Group: ${esc(alert.log_group)} | Time: ${esc(alert.created_at)}</div>
      <div>
        <div class="muted" style="font-size:11px; margin-bottom:4px">RAW EVIDENCE PAYLOAD</div>
        <div class="code-box">${esc(alert.evidence)}</div>
      </div>
      <div style="display:flex; gap:8px; flex-wrap:wrap">
        ${alert.status !== "RESOLVED" ? `<button class="btn btn-success btn-sm" onclick="soc.setAlertStatus('${esc(alert.alert_id)}', 'RESOLVED'); soc.closeAlertModal();">MARK RESOLVED</button>` : ""}
        ${alert.source_ip !== "-" ? `<button class="btn btn-danger btn-sm" onclick="soc.blockIp('${esc(alert.source_ip)}', '${esc(alert.rule_id)}'); soc.closeAlertModal();">BLOCK SOURCE IP</button>` : ""}
      </div>
    `;
    document.getElementById("alertModal").classList.remove("hidden");
  },

  closeAlertModal() {
    document.getElementById("alertModal").classList.add("hidden");
  },

  renderBlocklist(items) {
    const el = document.getElementById("blocklistPanel");
    if (!items.length) {
      el.innerHTML = `<div class="muted" style="font-size:12px">No blocked IPs in EC2 Security Group.</div>`;
      return;
    }
    el.innerHTML = items
      .map(
        (b) => `
        <div class="list-item flex-between">
          <div>
            <strong>${esc(b.ip)}</strong> <span class="pill pill-info">${esc(b.source)}</span>
            <div class="muted" style="font-size:11px">${esc(b.reason)}</div>
          </div>
          <button class="btn btn-outline btn-sm" onclick="soc.unblockIp('${esc(b.ip)}')">UNBLOCK</button>
        </div>`
      )
      .join("");
  },

  renderNotifications(items) {
    const el = document.getElementById("snsPanel");
    if (!items.length) {
      el.innerHTML = `<div class="muted" style="font-size:12px">No SNS notifications dispatched yet.</div>`;
      return;
    }
    el.innerHTML = items
      .slice(0, 8)
      .map(
        (n) => `
        <div class="list-item">
          <div class="flex-between">
            <span class="pill pill-${esc(n.severity)}">${esc(n.severity)}</span>
            <span class="muted" style="font-size:11px">${esc(n.sent_at)}</span>
          </div>
          <div style="font-weight:700; font-size:12px; margin-top:5px">${esc(n.subject)}</div>
          <div class="muted" style="font-size:11px; white-space:pre-line; margin-top:4px">${esc(n.message)}</div>
        </div>`
      )
      .join("");
  },

  renderLogs(logs) {
    const body = document.getElementById("logsBody");
    if (!logs.length) {
      body.innerHTML = `<tr><td colspan="5" class="muted">No CloudWatch logs match your filter.</td></tr>`;
      return;
    }
    body.innerHTML = logs
      .map(
        (l) => `
        <tr>
          <td>${esc(l.iso_time)}</td>
          <td>${esc(l.log_group)}</td>
          <td>${esc(l.source_ip)}</td>
          <td><span class="pill ${l.event_type === "THREAT" ? "pill-alarm" : "pill-ok"}">${esc(l.event_type)}</span></td>
          <td style="word-break:break-word">${esc(l.message)}</td>
        </tr>`
      )
      .join("");
  },

  async simulate(scenario) {
    try {
      const res = await api(`/api/simulate/${scenario}`, { method: "POST" });
      toast(`Simulated '${scenario}': ${res.events_sent} logs, ${res.alerts_triggered} alert(s)`);
      this.refresh();
    } catch (err) {
      toast(err.message, true);
    }
  },

  async ingestCustom(e) {
    e.preventDefault();
    const log_group = document.getElementById("customLogGroup").value;
    const message = document.getElementById("customLogMsg").value.trim();
    try {
      const res = await api("/api/logs/ingest", {
        method: "POST",
        body: JSON.stringify({ log_group, message }),
      });
      document.getElementById("customLogMsg").value = "";
      toast(
        res.alerts.length
          ? `THREAT DETECTED! Score ${res.threat_score}/100 (${res.alerts.length} alert)`
          : "Log ingested — no intrusion signature matched."
      );
      this.refresh();
    } catch (err) {
      toast(err.message, true);
    }
  },

  async setAlertStatus(alertId, status) {
    try {
      await api(`/api/alerts/${alertId}/status`, {
        method: "POST",
        body: JSON.stringify({ status }),
      });
      toast(`Alert ${alertId} -> ${status}`);
      this.refresh();
    } catch (err) {
      toast(err.message, true);
    }
  },

  async resolveAllAlerts() {
    try {
      const res = await api("/api/alerts/resolve-all", { method: "POST" });
      toast(`Resolved ${res.resolved_count} alert(s).`);
      this.refresh();
    } catch (err) {
      toast(err.message, true);
    }
  },

  async blockIp(ip, reason) {
    try {
      await api("/api/blocklist", { method: "POST", body: JSON.stringify({ ip, reason }) });
      toast(`Blocked ${ip} in EC2 Security Group`);
      this.refresh();
    } catch (err) {
      toast(err.message, true);
    }
  },

  async manualBlock(e) {
    e.preventDefault();
    const ip = document.getElementById("blockIpInput").value.trim();
    await this.blockIp(ip, "Manually blocked by SOC analyst");
    document.getElementById("blockIpInput").value = "";
  },

  async unblockIp(ip) {
    try {
      await api(`/api/blocklist/${encodeURIComponent(ip)}`, { method: "DELETE" });
      toast(`Unblocked ${ip}`);
      this.refresh();
    } catch (err) {
      toast(err.message, true);
    }
  },

  async resetDemo() {
    try {
      await api("/api/reset", { method: "POST" });
      toast("Demo reset to baseline telemetry.");
      this.refresh();
    } catch (err) {
      toast(err.message, true);
    }
  },

  exportAlertsCsv() {
    const alerts = this.lastData?.alerts || [];
    const header = ["alert_id", "created_at", "severity", "threat_score", "rule_id", "mitre_id", "source_ip", "status", "title"];
    const rows = alerts.map((a) =>
      header.map((k) => `"${String(a[k] ?? "").replace(/"/g, '""')}"`).join(",")
    );
    this._download("cloudguard_alerts.csv", [header.join(","), ...rows].join("\n"), "text/csv");
  },

  exportLogsJson() {
    const logs = this.lastData?.logs || [];
    this._download("cloudguard_logs.json", JSON.stringify(logs, null, 2), "application/json");
  },

  _download(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
    toast(`Exported ${filename}`);
  },
};

document.addEventListener("DOMContentLoaded", () => soc.init());
