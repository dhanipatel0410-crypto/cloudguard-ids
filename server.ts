import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express from "express";

import * as config from "./src/config.js";
import { CloudWatchStorage } from "./src/cloudwatchAdapter.js";
import { ThreatDetector } from "./src/detector.js";
import { runScenario, seedInitialTelemetry } from "./src/simulator.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const localFrontend = path.resolve(__dirname, "frontend");
const FRONTEND_DIR = fs.existsSync(localFrontend)
  ? localFrontend
  : path.resolve(process.cwd(), "frontend");
const IPV4_RE = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/;

const app = express();
const storage = new CloudWatchStorage();
const detector = new ThreatDetector(storage);

app.use(express.json());
app.use(express.static(FRONTEND_DIR));

app.get("/", (_req, res) => {
  res.sendFile(path.join(FRONTEND_DIR, "index.html"));
});

app.get("/api/health", (_req, res) => {
  res.json({
    status: "ok",
    mode: config.MODE,
    ec2_instance_id: config.EC2_INSTANCE_ID,
  });
});

app.get("/api/dashboard", (req, res) => {
  const status = typeof req.query.status === "string" ? req.query.status : "all";
  const severity = typeof req.query.severity === "string" ? req.query.severity : "all";
  const logGroup = typeof req.query.log_group === "string" ? req.query.log_group : "all";
  const q = typeof req.query.q === "string" ? req.query.q.trim() : "";

  const stats = storage.getDashboardStats();
  const alerts = storage.listAlerts(status, severity, 80);
  const logs = storage.getLogs(logGroup, q, 60);
  const blockedIps = storage.listBlockedIps();
  const notifications = storage.listNotifications(25);

  res.json({
    stats,
    alerts,
    logs,
    blocked_ips: blockedIps,
    notifications,
  });
});

app.post("/api/logs/ingest", (req, res) => {
  const data = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
  const message = String(data.message ?? "").trim();
  if (!message) {
    res.status(400).json({ error: "Log message is required" });
    return;
  }

  const logGroup = String(data.log_group || config.LOG_GROUP_HTTP).trim();
  const logStream = String(data.log_stream || config.EC2_INSTANCE_ID).trim();
  let sourceIp = String(data.source_ip || "").trim();
  if (!sourceIp) {
    const match = IPV4_RE.exec(message);
    sourceIp = match ? match[1] : "-";
  }

  const result = detector.ingestEvent({
    logGroup,
    logStream,
    message,
    sourceIp,
  });
  res.status(201).json(result);
});

app.post("/api/simulate/:scenario", (req, res) => {
  const scenario = String(req.params.scenario || "");
  try {
    const summary = runScenario(detector, scenario);
    res.status(200).json(summary);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(400).json({ error: msg });
  }
});

app.post("/api/alerts/:alert_id/status", (req, res) => {
  const alertId = String(req.params.alert_id || "");
  const data = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
  const newStatus = String(data.status ?? "").trim();
  const updated = storage.updateAlertStatus(alertId, newStatus);
  if (!updated) {
    res.status(404).json({ error: "Alert not found or invalid status" });
    return;
  }
  res.status(200).json({ alert: updated });
});

app.post("/api/alerts/resolve-all", (_req, res) => {
  const count = storage.resolveAllAlerts();
  res.status(200).json({ resolved_count: count });
});

app.post("/api/blocklist", (req, res) => {
  const data = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
  const ip = String(data.ip ?? "").trim();
  const reason = String(data.reason || "Manually blocked by SOC analyst").trim();
  if (!ip || ip === "-") {
    res.status(400).json({ error: "Valid IP address is required" });
    return;
  }
  const record = storage.blockIp(ip, reason, "ANALYST-SG");
  res.status(201).json({ blocked: record });
});

app.delete("/api/blocklist/:ip", (req, res) => {
  const ip = String(req.params.ip || "");
  const removed = storage.unblockIp(ip);
  if (!removed) {
    res.status(404).json({ error: "IP not found in blocklist" });
    return;
  }
  res.status(200).json({ unblocked: true, ip });
});

app.post("/api/reset", (_req, res) => {
  storage.clearAll();
  detector.resetState();
  seedInitialTelemetry(detector);
  res.status(200).json({ reset: true });
});

seedInitialTelemetry(detector);

const host = process.env.HOST || "0.0.0.0";
const port = Number.parseInt(process.env.PORT || "3000", 10);

app.listen(port, host, () => {
  console.log(`CloudGuard IDS SOC Dashboard running:`);
  console.log(`  Local:   http://127.0.0.1:${port}`);
  console.log(`  Network: http://${host}:${port}`);
});
