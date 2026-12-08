# Deploying CloudGuard IDS on AWS (EC2 + CloudWatch + SNS)

## 1. Provision CloudWatch Log Groups, Metric Filters, Alarms, and SNS
Using AWS CLI:
```powershell
aws cloudformation deploy `
  --template-file aws/cloudformation.yaml `
  --stack-name cloudguard-ids `
  --capabilities CAPABILITY_IAM `
  --parameter-overrides AlertEmail=your-email@example.com
```
Confirm the SNS subscription email sent to your inbox.

## 2. Connect Python IDS Engine to Real AWS CloudWatch & SNS
Set the environment variables and start `app.py` (or `collector/ec2_agent.py` on your EC2 instance):
```powershell
$env:IDS_MODE = "aws"
$env:AWS_REGION = "ap-south-1"
$env:SNS_TOPIC_ARN = "<SnsTopicArn from CloudFormation outputs>"
.\.venv\Scripts\python.exe app.py
```

## 3. Tail Real EC2 Logs (`/var/log/auth.log` or `/var/log/nginx/access.log`)
On an Ubuntu/Amazon Linux EC2 instance:
```bash
python3 collector/ec2_agent.py --file /var/log/auth.log --log-group /ec2/prod/auth.log --server http://<SOC_HOST>:5000
```

## 4. Clean Up AWS Resources
```powershell
aws cloudformation delete-stack --stack-name cloudguard-ids
```
