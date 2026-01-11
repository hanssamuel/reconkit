# reconkit

My lightweight network recon tool.

I use it to:
- scan an IP or subnet
- find open ports
- fingerprint services (HTTP, HTTPS/TLS certs, Postgres, SSH)
- export clean reports (JSON / JSONL / per-host files)

This is built for **my own networks** and environments where I have permission.

---

## What reconkit does

For each target host, reconkit:

1) **(Optional) Checks if the host is alive**
- Fast probe on common ports
- Skips dead IPs during subnet scans

2) **Scans ports**
- Connects with TCP dials
- Open means the connection succeeded

3) **Fingerprints open ports**
- **HTTP**: sends a `HEAD /` request and reads status + Server header  
- **HTTPS/TLS**: reads certificate details (CN / Issuer / NotAfter)  
  - If Go TLS fails (common with routers), reconkit falls back to **OpenSSL**
- **Postgres (5432)**: sends a minimal startup message and reads auth hints  
  - cleans binary junk into readable text
- **SSH (22)**: reads the banner
- Otherwise: marks as **unknown open**

4) **Outputs results**
- prints to terminal
- optionally writes JSON / JSONL / per-host JSON files

---

## Install / Build

### Build the binary
From the project root:

```bash
go fmt ./...
go build -o ./bin/reconkit ./cmd/reconkit

eof
