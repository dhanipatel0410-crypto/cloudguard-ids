export const MODE = (process.env.IDS_MODE || "local").toLowerCase();
export const AWS_REGION = process.env.AWS_REGION || "ap-south-1";
export const EC2_INSTANCE_ID = process.env.EC2_INSTANCE_ID || "i-0a9f4c82d1e7b3102";
export const EC2_HOSTNAME = process.env.EC2_HOSTNAME || "ip-172-31-18-42";

// CloudWatch Log Groups & SNS Topic
export const LOG_GROUP_SSH = process.env.LOG_GROUP_SSH || "/ec2/prod/auth.log";
export const LOG_GROUP_HTTP = process.env.LOG_GROUP_HTTP || "/ec2/prod/nginx-access.log";
export const LOG_GROUP_CLOUDTRAIL = process.env.LOG_GROUP_CLOUDTRAIL || "/aws/cloudtrail/security";
export const CLOUDWATCH_NAMESPACE = process.env.CLOUDWATCH_NAMESPACE || "CloudGuard/IDS";
export const SNS_TOPIC_ARN = process.env.SNS_TOPIC_ARN || "";

// Detection thresholds
export const SSH_BRUTE_THRESHOLD = Number.parseInt(process.env.SSH_BRUTE_THRESHOLD || "5", 10);
export const SSH_BRUTE_WINDOW_SECONDS = Number.parseInt(process.env.SSH_BRUTE_WINDOW_SECONDS || "60", 10);
export const SCAN_404_THRESHOLD = Number.parseInt(process.env.SCAN_404_THRESHOLD || "8", 10);
export const SCAN_404_WINDOW_SECONDS = Number.parseInt(process.env.SCAN_404_WINDOW_SECONDS || "60", 10);
export const AUTO_BLOCK_SCORE_THRESHOLD = Number.parseInt(process.env.AUTO_BLOCK_SCORE_THRESHOLD || "85", 10);
export const ALARM_ALERT_THRESHOLD = Number.parseInt(process.env.ALARM_ALERT_THRESHOLD || "3", 10);
