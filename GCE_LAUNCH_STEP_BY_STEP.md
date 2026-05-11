# NexScan on Google Cloud (GCE) — step-by-step

This deploys NexScan as 3 Docker services on one VM using `docker compose`:
- `web` (Flask UI + API)
- `worker` (Celery scanner)
- `redis` (broker + results)

The UI binds to `127.0.0.1:5000` on the VM by default, so it is NOT public. You access it via an SSH tunnel.

## 0) Prereqs
- You must have authorization to scan the target.
- If the target is private-network-only (RFC1918), the VM must be in a network that can reach it.

## 1) Create a VM
1. Google Cloud Console → Compute Engine → **VM instances** → **Create instance**
2. Region/zone: choose where you have free eligibility / where your private connectivity exists
3. Machine type: small/cheap (free-tier eligible where available)
4. Boot disk: Debian or Ubuntu
5. Firewall: do NOT open HTTP/HTTPS

## 2) Lock down network access
- VPC firewall rules: allow **SSH (22)** from **your IP** only.
- Do not allow inbound 5000/6379 from the internet.

## 3) SSH in
Use the Console SSH button or `gcloud compute ssh`.

## 4) Install Docker + Compose
On the VM:

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-plugin git
sudo usermod -aG docker $USER
exit
```

SSH back in.

## 5) Put the project on the VM

```bash
git clone <YOUR_REPO_URL> nexscan
cd nexscan
```

## 6) Set secrets / settings

```bash
export REDIS_PASSWORD='use-a-strong-password'
export NEXSCAN_API_KEY='use-a-long-random-api-key'
```

If (and only if) your target is private-network-only and the VM can reach it:

```bash
export ALLOW_PRIVATE_TARGETS='true'
```

## 7) Start NexScan

```bash
docker compose up -d --build
docker compose ps
```

## 8) Access the UI securely (SSH tunnel)
From your laptop:

```bash
ssh -L 5000:127.0.0.1:5000 <USER>@<VM_EXTERNAL_IP>
```

Then open:
- http://127.0.0.1:5000

## 9) Operations

```bash
docker compose logs --tail 200 web
docker compose logs --tail 200 worker
```
