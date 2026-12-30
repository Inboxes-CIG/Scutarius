# Backup and Restore (English)

[Deutsch](Backup-und-Restore-DE.md) · [Installation](Installation-EN.md) · [Wiki home](Home.md)

![Backup page](assets/backup.png)

## Three kinds of backups

### 1. Pre-installation backup (automatic)

Before every installation the installer creates a backup of the existing
configuration:

```text
/var/backups/scutarius/preinstall-<YYYYMMDD-HHMMSS>.tar.gz
/var/backups/scutarius/preinstall-latest.tar.gz
```

- Permissions `0600 root:root`, symlink to the newest archive.
- Contents include `/etc/scutarius` (state, PKI, TLS, keys), netplan,
  WireGuard, strongSwan/swanctl, ocserv, Suricata, FRR, chrony, fail2ban, SSH
  configuration, systemd unit files, `/var/lib/extrausers`, and helpers.
- It contains secrets – store it safely.
- Create only a backup:

```bash
sudo bash provision/install.sh --backup-only
```

### 2. Configuration backups (manual, GUI)

Under **System → Backup & Restore**:

- Create a backup (include system configuration and/or secrets).
- The archive is stored under `/etc/scutarius/backups/` as
  `scutarius-config-<timestamp>-<hex>.tar.gz` (manifest, SHA-256, size limits).
- Download, inspect, delete backups, or limit them to the newest N with
  **Prune**.

### 3. Scheduled backups (optional)

- Card **Scheduled backups & retention** in the same tab.
- systemd timer `scutarius-config-backup.timer`: interval 1–168 h (default
  24 h), retention newest 1–1000 backups (default 10), system configuration/
  secrets selectable.
- **Run now** starts a run manually (only when enabled). Status and the last
  error are shown in the GUI and in `/etc/scutarius/backup-schedule.json`.

## Restore

1. Upload an archive under **Inspect & restore backup** and optionally only
   inspect it (nothing is written) or restore it with confirmation.
2. A pre-restore backup is created automatically before a restore. If a
   component fails, the previous state is restored.
3. Netplan is not applied directly (Interfaces page/confirmation flow);
   TLS/management changes take effect only after a web GUI restart.
4. After a restore containing `backup-schedule.json`, save the schedule again
   in the **Backup** tab so the timer is applied (see the restore result
   warning).

## Notes

- Archives with secrets contain password hashes and private keys – never pass
  them on unprotected.
- There is no archive encryption and no offsite shipping; logs and runtime
  data are not part of the backups.
- WireGuard, IPsec and OpenVPN stay disabled after a fresh installation until
  configured in the GUI; restoring an active configuration restores the saved
  state.
