# NexScan on AWS EC2 (step-by-step)

This guide deploys NexScan as 3 Docker services on one EC2 instance:
- `web` (Flask UI + API)
- `worker` (Celery scanner)
- `redis` (broker + results)

By default, the UI binds to `127.0.0.1:5000` on the EC2 instance, so it is NOT public. You access it via an SSH tunnel.

## 0) Prereqs
- You must have authorization to scan the target.
- If the target is private-network-only (RFC1918), the EC2 instance must be in a network that can reach it (same VPC/subnet, VPN, peering, etc.).

## 1) Launch the EC2 instance
1. AWS Console → EC2 → **Launch instance**
2. Name: `nexscan-ec2`
3. AMI: **Ubuntu LTS** (22.04 or 24.04)
4. Instance type: Free Tier–eligible micro
5. Key pair: create/download `nexscan.pem`
6. Network / Security group (inbound):
   - Allow **SSH 22** from **your IP only**
   - Do NOT open ports 5000/6379 to the internet
7. Storage: 8–16GB gp3
8. Launch

## 2) SSH into EC2
From your laptop:

```bash
ssh -i nexscan.pem ubuntu@EC2_PUBLIC_IP
```

## 3) Install Docker + Compose
On EC2:

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-plugin git
sudo usermod -aG docker $USER
exit
```

SSH back in:

```bash
ssh -i nexscan.pem ubuntu@EC2_PUBLIC_IP
docker version
```

## 4) Upload or clone your project
Option A (git):

```bash
git clone <YOUR_REPO_URL> nexscan
cd nexscan
```

Option B (SCP from your PC):

```bash
# run on your PC
scp -i nexscan.pem -r "./Autonomous vulnerability  scanner" ubuntu@EC2_PUBLIC_IP:~/nexscan

# then on EC2
cd ~/nexscan
```

## 5) Set secrets / settings
On EC2:

```bash
export REDIS_PASSWORD='use-a-strong-password'
export NEXSCAN_API_KEY='use-a-long-random-api-key'
```

If (and only if) your target is private-network-only and EC2 can reach it, enable private targets:

```bash
export ALLOW_PRIVATE_TARGETS='true'
```

## 6) Start NexScan
On EC2:

```bash
docker compose up -d --build
docker compose ps
```

## 7) Access the UI securely (SSH tunnel)
On your laptop (keep this running):

```bash
ssh -i nexscan.pem -L 5000:127.0.0.1:5000 ubuntu@EC2_PUBLIC_IP
```

Then open:
- http://127.0.0.1:5000

## 8) Operations
Logs:

```bash
docker compose logs --tail 200 web
docker compose logs --tail 200 worker
```

Restart:

```bash
docker compose restart
```

Stop:

```bash
docker compose down
```

## 9) Cost safety
- Keep only one EC2 instance running.
- Do not add NAT Gateway / ALB unless you expect extra charges.
- Your scan budgets are enforced via env vars in `docker-compose.yml`.
