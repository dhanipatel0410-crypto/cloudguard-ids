import * as config from "./config.js";
import type { Severity } from "./rules.js";

export type AlertStatus = "OPEN" | "ACKNOWLEDGED" | "RESOLVED";

export interface LogRecord {
  id: number;
  timestamp: number;
  iso_time: string;
  log_group: string;
  log_stream: string;
  source_ip: string;
  event_type: string;
  message: string;
  threat_score: number;
}

export interface MetricRecord {
  id: number;
  timestamp: number;
  metric_name: string;
  value: number;
  unit: string;
}

export interface AlertRecord {
  alert_id: string;
  created_at: string;
  timestamp: number;
  severity: Severity;
  threat_score: number;
  rule_id: string;
  title: string;
  mitre_id: string;
  source_ip: string;
  log_group: string;
  evidence: string;
  status: AlertStatus;
}

export interface BlockedIpRecord {
  ip: string;
  reason: string;
  source: string;
  blocked_at: string;
  _seq?: number;
}

export interface SnsNotificationRecord {
  id: number;
  sent_at: string;
  severity: string;
  subject: string;
  message: string;
}

export interface DashboardStats {
  mode: string;
  ec2_instance_id: string;
  ec2_hostname: string;
  total_logs: number;
  open_alerts: number;
  critical_alerts: number;
  blocked_ips_count: number;
  alarm_state: "ALARM" | "OK";
  severity_breakdown: Record<Severity, number>;
  metrics_totals: Record<string, number>;
  log_group_counts: Record<string, number>;
  top_attackers: Array<{
    source_ip: string;
    alert_count: number;
    max_score: number;
  }>;
}

function formatUtcIso(tsSeconds: number): string {
  return new Date(tsSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

/**
 * In-memory CloudWatch Logs, Metrics, SNS Alerts, and EC2 Security Group Blocklist storage.
 */
export class CloudWatchStorage {
  private logs: LogRecord[] = [];
  private metrics: MetricRecord[] = [];
  private alerts = new Map<string, { record: AlertRecord; seq: number }>();
  private blockedIps = new Map<string, BlockedIpRecord>();
  private notifications: SnsNotificationRecord[] = [];
  private logSeq = 0;
  private metricSeq = 0;
  private alertSeq = 0;
  private blockSeq = 0;
  private notificationSeq = 0;

  constructor() {
    if (config.MODE === "aws") {
      console.warn("[CloudGuard IDS] AWS forwarding mode requested — running with local in-memory CloudWatch store.");
    }
  }

  putLogEvent(params: {
    logGroup: string;
    logStream: string;
    message: string;
    sourceIp?: string;
    eventType?: string;
    threatScore?: number;
    ts?: number;
  }): LogRecord {
    const nowTs = params.ts ?? Date.now() / 1000;
    const isoTime = formatUtcIso(nowTs);
    this.logSeq += 1;
    const record: LogRecord = {
      id: this.logSeq,
      timestamp: nowTs,
      iso_time: isoTime,
      log_group: params.logGroup,
      log_stream: params.logStream,
      source_ip: params.sourceIp ?? "-",
      event_type: params.eventType ?? "INFO",
      message: params.message,
      threat_score: Math.trunc(params.threatScore ?? 0),
    };
    this.logs.push(record);
    return record;
  }

  getLogs(logGroup = "", query = "", limit = 80): LogRecord[] {
    const qLower = query.toLowerCase();
    const filtered: LogRecord[] = [];
    for (let i = this.logs.length - 1; i >= 0; i -= 1) {
      const row = this.logs[i];
      if (logGroup && logGroup !== "all" && row.log_group !== logGroup) {
        continue;
      }
      if (qLower) {
        const matches =
          row.message.toLowerCase().includes(qLower) ||
          row.source_ip.toLowerCase().includes(qLower) ||
          row.event_type.toLowerCase().includes(qLower);
        if (!matches) {
          continue;
        }
      }
      filtered.push(row);
      if (filtered.length >= limit) {
        break;
      }
    }
    return filtered;
  }

  putMetric(metricName: string, value: number, unit = "Count"): void {
    this.metricSeq += 1;
    this.metrics.push({
      id: this.metricSeq,
      timestamp: Date.now() / 1000,
      metric_name: metricName,
      value: Number(value),
      unit,
    });
  }

  saveAlert(alert: AlertRecord): AlertRecord {
    this.alertSeq += 1;
    const stored: AlertRecord = {
      ...alert,
      threat_score: Math.trunc(alert.threat_score),
      status: alert.status || "OPEN",
    };
    this.alerts.set(stored.alert_id, { record: stored, seq: this.alertSeq });
    return stored;
  }

  listAlerts(status = "", severity = "", limit = 100): AlertRecord[] {
    const statusFilter = status && status !== "all" ? status.toUpperCase() : "";
    const severityFilter = severity && severity !== "all" ? severity.toUpperCase() : "";

    const rows = Array.from(this.alerts.values())
      .filter(({ record }) => {
        if (statusFilter && record.status !== statusFilter) return false;
        if (severityFilter && record.severity !== severityFilter) return false;
        return true;
      })
      .sort((a, b) => b.record.timestamp - a.record.timestamp || b.seq - a.seq)
      .slice(0, limit)
      .map((entry) => entry.record);

    return rows;
  }

  updateAlertStatus(alertId: string, status: string): AlertRecord | null {
    const normalized = status.toUpperCase() as AlertStatus;
    if (normalized !== "OPEN" && normalized !== "ACKNOWLEDGED" && normalized !== "RESOLVED") {
      return null;
    }
    const existing = this.alerts.get(alertId);
    if (!existing) {
      return null;
    }
    existing.record = { ...existing.record, status: normalized };
    return existing.record;
  }

  resolveAllAlerts(): number {
    let count = 0;
    for (const entry of this.alerts.values()) {
      if (entry.record.status !== "RESOLVED") {
        entry.record = { ...entry.record, status: "RESOLVED" };
        count += 1;
      }
    }
    return count;
  }

  blockIp(ip: string, reason: string, source = "AUTO-SG"): BlockedIpRecord {
    const now = formatUtcIso(Date.now() / 1000);
    this.blockSeq += 1;
    const record: BlockedIpRecord = {
      ip,
      reason,
      source,
      blocked_at: now,
      _seq: this.blockSeq,
    };
    this.blockedIps.set(ip, record);
    return { ip: record.ip, reason: record.reason, source: record.source, blocked_at: record.blocked_at };
  }

  unblockIp(ip: string): boolean {
    return this.blockedIps.delete(ip);
  }

  isIpBlocked(ip: string): boolean {
    return this.blockedIps.has(ip);
  }

  listBlockedIps(): BlockedIpRecord[] {
    return Array.from(this.blockedIps.values())
      .sort((a, b) => b.blocked_at.localeCompare(a.blocked_at) || (b._seq ?? 0) - (a._seq ?? 0))
      .map(({ ip, reason, source, blocked_at }) => ({ ip, reason, source, blocked_at }));
  }

  publishSnsNotification(subject: string, message: string, severity = "HIGH"): SnsNotificationRecord {
    const now = formatUtcIso(Date.now() / 1000);
    this.notificationSeq += 1;
    const record: SnsNotificationRecord = {
      id: this.notificationSeq,
      sent_at: now,
      severity,
      subject,
      message,
    };
    this.notifications.push(record);
    return record;
  }

  listNotifications(limit = 30): SnsNotificationRecord[] {
    return this.notifications.slice(-limit).reverse();
  }

  getDashboardStats(): DashboardStats {
    const totalLogs = this.logs.length;
    let openAlerts = 0;
    let criticalAlerts = 0;

    const severityBreakdown: Record<Severity, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
    };

    const attackerMap = new Map<string, { alert_count: number; max_score: number }>();

    for (const { record } of this.alerts.values()) {
      if (record.status === "OPEN") {
        openAlerts += 1;
      }
      if (record.status !== "RESOLVED" && record.severity === "CRITICAL") {
        criticalAlerts += 1;
      }
      severityBreakdown[record.severity] = (severityBreakdown[record.severity] || 0) + 1;

      const prev = attackerMap.get(record.source_ip);
      if (prev) {
        prev.alert_count += 1;
        prev.max_score = Math.max(prev.max_score, record.threat_score);
      } else {
        attackerMap.set(record.source_ip, {
          alert_count: 1,
          max_score: record.threat_score,
        });
      }
    }

    const metricsTotals: Record<string, number> = {};
    for (const metric of this.metrics) {
      metricsTotals[metric.metric_name] = (metricsTotals[metric.metric_name] || 0) + metric.value;
    }

    const logGroupCounts: Record<string, number> = {};
    for (const log of this.logs) {
      logGroupCounts[log.log_group] = (logGroupCounts[log.log_group] || 0) + 1;
    }

    const topAttackers = Array.from(attackerMap.entries())
      .map(([source_ip, stats]) => ({
        source_ip,
        alert_count: stats.alert_count,
        max_score: stats.max_score,
      }))
      .sort((a, b) => b.alert_count - a.alert_count || b.max_score - a.max_score)
      .slice(0, 5);

    const alarmState: "ALARM" | "OK" =
      openAlerts >= config.ALARM_ALERT_THRESHOLD || criticalAlerts > 0 ? "ALARM" : "OK";

    return {
      mode: config.MODE,
      ec2_instance_id: config.EC2_INSTANCE_ID,
      ec2_hostname: config.EC2_HOSTNAME,
      total_logs: totalLogs,
      open_alerts: openAlerts,
      critical_alerts: criticalAlerts,
      blocked_ips_count: this.blockedIps.size,
      alarm_state: alarmState,
      severity_breakdown: severityBreakdown,
      metrics_totals: metricsTotals,
      log_group_counts: logGroupCounts,
      top_attackers: topAttackers,
    };
  }

  clearAll(): void {
    this.logs = [];
    this.metrics = [];
    this.alerts.clear();
    this.blockedIps.clear();
    this.notifications = [];
    this.logSeq = 0;
    this.metricSeq = 0;
    this.alertSeq = 0;
    this.blockSeq = 0;
    this.notificationSeq = 0;
  }
}
