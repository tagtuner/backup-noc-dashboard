# Multi-Site Backup NOC Dashboard

A lightweight, **self-hosted, zero-SaaS** monitoring dashboard and alerter for multi-site infrastructure backups — built with **Python 3 standard library** (zero heavy frameworks or recurring license costs).

![Multi-Site Backup NOC Dashboard Preview](assets/dashboard-preview.png)

## Why We Built It
Managing critical backups across multiple sites meant checking separate consoles, risking silent job failures, and discovering full backup disks too late. This dashboard brings **every workload, storage pool, SMART disk check, and stale-job alert** into one clean screen.

## Features
- **Single-Pane Multi-Site Matrix** — group workloads by location with staggered minute slots (`:00` → `:50`).
- **Stale-Job Detection** — flags `CRITICAL` if a scheduled backup stops updating or exceeds `stale_hours`.
- **RTO vs. Restore Duration Tracking** — compares measured restore-test duration against each workload's target RTO (`RTO OK` / `RE-TEST DUE` / `RTO BREACH` / `UNTESTED`).
- **Thread-Safe SMB Veeam Log Polling** — uses `tempfile.mkstemp()` so concurrent polls never collide.
- **File / Config Backup Checks** — works for Veeam `.vbk/.vib`, firewall `config.xml`, DNS `AdGuardHome.yaml`, tarballs, or SQL dumps.
- **Storage Capacity & SMART Disk Health** — monitors mount free space and `smartctl -H` health.
- **SMTP Alerting** — sends clean HTML alerts only when jobs are `CRITICAL` (credentials via environment variables).
- **JSON API** — `GET /api/state` for easy integration with other tools.

## Quick Install (5 Minutes on Debian / Ubuntu)

```bash
git clone https://github.com/tagtuner/backup-noc-dashboard.git
cd backup-noc-dashboard
cp config.example.json config.json
nano config.json   # Add your own sites, paths, and thresholds
python3 app.py
```

Open `http://<your-server-ip>:8085/` in your browser.

### Optional: System Packages for SMB & SMART Checks
```bash
sudo apt update && sudo apt install -y smbclient smartmontools
```

### Run as a `systemd` Service
```bash
sudo mkdir -p /opt/backup-noc-dashboard
sudo cp -r . /opt/backup-noc-dashboard/
sudo cp backup-noc.service.example /etc/systemd/system/backup-noc.service
sudo systemctl daemon-reload
sudo systemctl enable --now backup-noc.service
```

### Secrets Best Practice
Keep SMTP / SMB passwords **out** of `config.json` by setting environment variables in `/etc/backup-noc.env` (`chmod 600`):
```env
BACKUP_NOC_SMTP_USER=your-smtp-user
BACKUP_NOC_SMTP_PASS=your-smtp-password
VEEAM_SMB_USER=your-smb-reader
VEEAM_SMB_PASS=your-smb-password
```

### Proven Recoverability: RTO vs. Restore Duration
A green backup job proves bytes landed somewhere — not that you can recover within your business window.

Copy `restore_tests.example.json` to `restore_tests.json` (gitignored) to track measured restore-test durations alongside each job's target RTO:

```bash
cp restore_tests.example.json restore_tests.json
```

Each job gets an **RTO vs. Restore** badge:
- **`RTO OK`** — `duration <= rto_minutes` and test date within `90` days (configurable via `rto_retest_days` in `config.json`)
- **`RE-TEST DUE`** — passed RTO, but last restore test is older than `90` days
- **`RTO BREACH`** — measured restore exceeded target RTO (or `restore_result != "PASS"`)
- **`EST. ~XXm`** — honest auto-estimate from full backup image size (`20m` overhead + `@ 50 MB/s` sustained LAN throughput; `~15m` for firewall/config imports). Clearly separated from proven `RTO OK` and **not** counted as `RTO-Verified`.
- **`UNTESTED`** — no restore test or image size available yet

The **`RTO-Verified`** KPI card **auto-hides** when `0` manual restore tests are recorded, keeping the top bar clean until real tests are logged.

> **Phase 2 Roadmap:** Auto-parse restore duration directly from Veeam SureBackup / restore session logs so test records update without manual JSON edits.

### Companion: Automated Every-2H Firewall & DNS Config Backup
An example pull script is included at [`scripts/backup_pfsense_configs.example.sh`](scripts/backup_pfsense_configs.example.sh) to back up pfSense `config.xml` and AdGuardHome `AdGuardHome.yaml` every 2 hours with 30-day retention and `*-latest.*` symlinks (ready for this dashboard's `file` job checks):

```bash
cp scripts/backup_pfsense_configs.example.sh ~/backup_pfsense_configs.sh
chmod +x ~/backup_pfsense_configs.sh
nano ~/backup_pfsense_configs.sh   # Replace placeholder sites/paths/SSH key
(crontab -l 2>/dev/null; echo '10 */2 * * * ~/backup_pfsense_configs.sh >/dev/null 2>&1') | crontab -
```

## Security Notice
- All IPs and names in `config.example.json` and the preview image use RFC 5737 / anonymized placeholders.
- `config.json`, `state.json`, `.env`, and logs are excluded via `.gitignore`.

## Need Help Deploying?
If you'd like help setting up multi-site backup monitoring, Veeam schedules, or firewall/DNS config backups for your organization, feel free to open an issue or reach out on [LinkedIn](https://www.linkedin.com/in/tanveer-hassan-bb3b51201/)!

## License
MIT License — free to use, modify, and share.
