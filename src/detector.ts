import crypto from "node:crypto";
import * as config from "./config.js";
import { CloudWatchStorage, type AlertRecord, type LogRecord } from "./cloudwatchAdapter.js";
import { SIGNATURE_RULES, type Severity } from "./rules.js";

const SSH_FAIL_RE = /Failed password for (?:invalid user )?(\S+) from ([\d.]+)/i;
const HTTP_STATUS_RE = /"\s+(404|403|401|500)\s+/;

export interface IngestResult {
  log: LogRecord;
  alerts: AlertRecord[];
  threat_score: number;
}

function formatUtcIso(tsSeconds: number): string {
  return new Date(tsSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

export class ThreatDetector {
  public readonly storage: CloudWatchStorage;
  private sshFailures = new Map<string, Array<{ ts: number; username: string }>>();
  private httpErrors = new Map<string, number[]>();
  private recentAlertKeys = new Map<string, number>();

  constructor(storage: CloudWatchStorage) {
    this.storage = storage;
  }

  private pruneSshWindow(entries: Array<{ ts: number; username: string }>, cutoff: number): void {
    while (entries.length > 0 && entries[0].ts < cutoff) {
      entries.shift();
    }
  }

  private pruneTimestampWindow(entries: number[], cutoff: number): void {
    while (entries.length > 0 && entries[0] < cutoff) {
      entries.shift();
    }
  }

  private emitAlert(params: {
    ruleId: string;
    title: string;
    severity: Severity;
    threatScore: number;
    mitreId: string;
    sourceIp: string;
    logGroup: string;
    evidence: string;
    nowTs: number;
  }): AlertRecord | null {
    // Cooldown of 15s for identical (rule_id, source_ip) alerts to prevent alert flooding
    const dedupKey = `${params.ruleId}::${params.sourceIp}`;
    const lastSeen = this.recentAlertKeys.get(dedupKey) ?? 0;
    if (params.nowTs - lastSeen < 15) {
      return null;
    }
    this.recentAlertKeys.set(dedupKey, params.nowTs);

    const alert: AlertRecord = {
      alert_id: `ALT-${crypto.randomUUID().replace(/-/g, "").slice(0, 8).toUpperCase()}`,
      created_at: formatUtcIso(params.nowTs),
      timestamp: params.nowTs,
      severity: params.severity,
      threat_score: params.threatScore,
      rule_id: params.ruleId,
      title: params.title,
      mitre_id: params.mitreId,
      source_ip: params.sourceIp,
      log_group: params.logGroup,
      evidence: params.evidence.slice(0, 500),
      status: "OPEN",
    };

    this.storage.saveAlert(alert);
    this.storage.putMetric("ThreatAlertsTriggered", 1);
    this.storage.putMetric("ThreatScoreMax", params.threatScore, "None");

    if (params.severity === "CRITICAL" || params.severity === "HIGH") {
      this.storage.publishSnsNotification(
        `[${params.severity}] CloudGuard IDS: ${params.title} (${params.sourceIp})`,
        `Rule: ${params.ruleId} | MITRE: ${params.mitreId} | Score: ${params.threatScore}/100\n` +
          `Source IP: ${params.sourceIp} | Log Group: ${params.logGroup}\n` +
          `Evidence: ${params.evidence}`,
        params.severity
      );
    }

    if (
      params.threatScore >= config.AUTO_BLOCK_SCORE_THRESHOLD &&
      params.sourceIp !== "-" &&
      params.sourceIp !== "127.0.0.1"
    ) {
      this.storage.blockIp(
        params.sourceIp,
        `Auto-blocked by ${params.ruleId} (score ${params.threatScore})`,
        "AUTO-EC2-SG"
      );
      this.storage.putMetric("BlockedSourceIPs", 1);
    }

    return alert;
  }

  ingestEvent(params: {
    logGroup: string;
    message: string;
    sourceIp?: string;
    logStream?: string;
    timestamp?: number;
  }): IngestResult {
    const nowTs = params.timestamp ?? Date.now() / 1000;
    const sourceIp = params.sourceIp || "-";
    const stream = params.logStream || config.EC2_INSTANCE_ID;
    const alertsTriggered: AlertRecord[] = [];
    let maxScore = 0;

    this.storage.putMetric("EventsIngested", 1);

    if (sourceIp !== "-" && this.storage.isIpBlocked(sourceIp)) {
      this.storage.putMetric("BlockedAttackRequests", 1);
    }

    // 1. Signature rules
    for (const rule of SIGNATURE_RULES) {
      if (rule.pattern.test(params.message)) {
        maxScore = Math.max(maxScore, rule.threatScore);
        const alert = this.emitAlert({
          ruleId: rule.ruleId,
          title: rule.title,
          severity: rule.severity,
          threatScore: rule.threatScore,
          mitreId: rule.mitreId,
          sourceIp,
          logGroup: params.logGroup,
          evidence: params.message,
          nowTs,
        });
        if (alert) {
          alertsTriggered.push(alert);
        }
      }
    }

    // 2. Behavioral rule: SSH Brute-Force & Credential Stuffing
    const sshMatch = SSH_FAIL_RE.exec(params.message);
    if (sshMatch) {
      const username = sshMatch[1];
      const attackerIp = sourceIp === "-" ? sshMatch[2] : sourceIp;
      this.storage.putMetric("FailedSSHLogins", 1);

      let entries = this.sshFailures.get(attackerIp);
      if (!entries) {
        entries = [];
        this.sshFailures.set(attackerIp, entries);
      }
      entries.push({ ts: nowTs, username });
      this.pruneSshWindow(entries, nowTs - config.SSH_BRUTE_WINDOW_SECONDS);

      const failCount = entries.length;
      const uniqueUsers = new Set(entries.map((e) => e.username)).size;

      if (failCount >= config.SSH_BRUTE_THRESHOLD) {
        const score = Math.min(98, 86 + failCount);
        maxScore = Math.max(maxScore, score);
        const alert = this.emitAlert({
          ruleId: "RULE_SSH_BRUTE_FORCE",
          title: `SSH Brute-Force Attack (${failCount} failures in ${config.SSH_BRUTE_WINDOW_SECONDS}s)`,
          severity: "CRITICAL",
          threatScore: score,
          mitreId: "T1110",
          sourceIp: attackerIp,
          logGroup: params.logGroup,
          evidence: `${failCount} failed logins targeting ${uniqueUsers} user(s). Latest: ${params.message}`,
          nowTs,
        });
        if (alert) {
          alertsTriggered.push(alert);
        }
      }
    }

    // 3. Behavioral rule: Port / Web 404 Scanning Spike
    if (params.logGroup === config.LOG_GROUP_HTTP && HTTP_STATUS_RE.test(params.message) && sourceIp !== "-") {
      let entries = this.httpErrors.get(sourceIp);
      if (!entries) {
        entries = [];
        this.httpErrors.set(sourceIp, entries);
      }
      entries.push(nowTs);
      this.pruneTimestampWindow(entries, nowTs - config.SCAN_404_WINDOW_SECONDS);
      const errCount = entries.length;

      if (errCount >= config.SCAN_404_THRESHOLD) {
        maxScore = Math.max(maxScore, 76);
        const alert = this.emitAlert({
          ruleId: "RULE_SCAN_SPIKE",
          title: `Automated Web / Port Scan Burst (${errCount} error probes)`,
          severity: "HIGH",
          threatScore: 76,
          mitreId: "T1046",
          sourceIp,
          logGroup: params.logGroup,
          evidence: `${errCount} 4xx/5xx probes from ${sourceIp}. Latest: ${params.message}`,
          nowTs,
        });
        if (alert) {
          alertsTriggered.push(alert);
        }
      }
    }

    const eventType = maxScore > 0 ? "THREAT" : "NORMAL";
    const storedLog = this.storage.putLogEvent({
      logGroup: params.logGroup,
      logStream: stream,
      message: params.message,
      sourceIp,
      eventType,
      threatScore: maxScore,
      ts: nowTs,
    });

    return {
      log: storedLog,
      alerts: alertsTriggered,
      threat_score: maxScore,
    };
  }

  resetState(): void {
    this.sshFailures.clear();
    this.httpErrors.clear();
    this.recentAlertKeys.clear();
  }
}
