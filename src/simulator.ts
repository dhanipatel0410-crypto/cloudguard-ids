import * as config from "./config.js";
import type { AlertRecord } from "./cloudwatchAdapter.js";
import { ThreatDetector } from "./detector.js";

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

function nowSyslog(): string {
  const d = new Date();
  const mon = MONTHS[d.getUTCMonth()];
  const day = String(d.getUTCDate()).padStart(2, " ");
  return `${mon} ${day} ${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())}`;
}

function nowClf(): string {
  const d = new Date();
  const mon = MONTHS[d.getUTCMonth()];
  return `${pad2(d.getUTCDate())}/${mon}/${d.getUTCFullYear()}:${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())} +0000`;
}

function randInt(min: number, max: number): number {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function randChoice<T>(items: T[]): T {
  return items[Math.floor(Math.random() * items.length)];
}

export function runScenario(
  detector: ThreatDetector,
  scenario: string
): { scenario: string; events_sent: number; alerts_triggered: number } {
  const host = config.EC2_HOSTNAME;
  let eventsSent = 0;
  const alertsCreated: AlertRecord[] = [];

  const emit = (logGroup: string, message: string, sourceIp: string): void => {
    const res = detector.ingestEvent({ logGroup, message, sourceIp });
    eventsSent += 1;
    alertsCreated.push(...res.alerts);
  };

  if (scenario === "normal") {
    const normalIps = ["103.21.44.12", "49.36.112.88", "157.48.91.19"];
    const paths = ["/", "/dashboard", "/api/status", "/assets/app.js", "/docs"];
    for (let i = 0; i < 5; i += 1) {
      const ip = randChoice(normalIps);
      const reqPath = randChoice(paths);
      emit(
        config.LOG_GROUP_HTTP,
        `${ip} - - [${nowClf()}] "GET ${reqPath} HTTP/1.1" 200 1420 "-" "Mozilla/5.0"`,
        ip
      );
    }
    emit(
      config.LOG_GROUP_SSH,
      `${nowSyslog()} ${host} sshd[4102]: Accepted publickey for ec2-user from 10.0.1.15 port 54312 ssh2`,
      "10.0.1.15"
    );
  } else if (scenario === "ssh_bruteforce") {
    const attacker = `185.220.101.${randInt(10, 240)}`;
    const users = ["root", "admin", "ubuntu", "ec2-user", "postgres", "oracle"];
    for (let i = 0; i < 6; i += 1) {
      const user = users[i % users.length];
      emit(
        config.LOG_GROUP_SSH,
        `${nowSyslog()} ${host} sshd[${5200 + i}]: Failed password for invalid user ${user} from ${attacker} port ${41000 + i} ssh2`,
        attacker
      );
    }
  } else if (scenario === "sqli_xss") {
    const attacker = `45.155.205.${randInt(10, 240)}`;
    const payloads = [
      '/login?user=admin\' OR 1=1-- HTTP/1.1" 403 512',
      '/search?q=<script>alert(document.cookie)</script> HTTP/1.1" 400 418',
      '/api/items?id=1 UNION SELECT username,password FROM users HTTP/1.1" 500 890',
      '/../../etc/passwd HTTP/1.1" 404 312',
    ];
    for (const p of payloads) {
      emit(
        config.LOG_GROUP_HTTP,
        `${attacker} - - [${nowClf()}] "GET ${p} "-" "sqlmap/1.7"`,
        attacker
      );
    }
  } else if (scenario === "port_scan") {
    const scanner = `91.241.19.${randInt(10, 240)}`;
    const probes = [
      "/.env",
      "/wp-admin/install.php",
      "/phpmyadmin/",
      "/.git/config",
      "/admin/config.php",
      "/actuator/env",
      "/api/v1/debug",
      "/server-status",
      "/backup.zip",
    ];
    for (const uri of probes) {
      emit(
        config.LOG_GROUP_HTTP,
        `${scanner} - - [${nowClf()}] "GET ${uri} HTTP/1.1" 404 196 "-" "Nmap Scripting Engine"`,
        scanner
      );
    }
  } else if (scenario === "iam_escalation") {
    const attacker = `198.51.100.${randInt(10, 240)}`;
    emit(
      config.LOG_GROUP_CLOUDTRAIL,
      `CloudTrail event ConsoleLogin by user dev-intern from ${attacker} without MFA succeeded=true`,
      attacker
    );
    emit(
      config.LOG_GROUP_CLOUDTRAIL,
      `CloudTrail event AttachUserPolicy target=dev-intern policy=arn:aws:iam::aws:policy/AdministratorAccess sourceIP=${attacker}`,
      attacker
    );
    emit(
      config.LOG_GROUP_SSH,
      `${nowSyslog()} ${host} sudo: dev-intern : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/dev-intern ; COMMAND=/bin/bash`,
      attacker
    );
  } else {
    throw new Error(`Unknown simulation scenario: ${scenario}`);
  }

  return {
    scenario,
    events_sent: eventsSent,
    alerts_triggered: alertsCreated.length,
  };
}

export function seedInitialTelemetry(detector: ThreatDetector): boolean {
  if (detector.storage.getLogs("", "", 1).length > 0) {
    return false;
  }
  runScenario(detector, "normal");
  runScenario(detector, "ssh_bruteforce");
  return true;
}
