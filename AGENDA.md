# Scutarius - Agenda

Stand: nach Phase 33 (Scutarius 0.0.1_dev)

## Offen

- [ ] Aktuell keine offenen Punkte aus der bisherigen Agenda.

## Erledigt

- **Phase 28 - WireGuard-Feinschliff**: Schlüsselrotation pro Interface/Peer,
  JSON-Import/Export, Read-only ohne Schlüssel/Konfigurationen.
- **Phase 29 - Backup & Restore**: optional zeitgesteuerte Backups per
  Systemd-Timer und Retention-Policy.
- **Phase 30 - IPsec**: nur Site-to-Site/LAN-to-LAN, kein Roadwarrior und keine
  vorgefertigten Verbindungen; pro Verbindung VTI (route-based) oder
  Policy-based wählbar.
- **Phase 31 - OpenConnect**: kein Standard-/Default-Benutzer mehr.
- **Phase 32 - Installer**: interaktiver Konsolen-Assistent (ohne WireGuard-/IPsec-Abfragen), optionaler Bootstrap-Netzplan und automatisches Pre-Installations-Backup.
- **Phase 33 - VPN-Standard aus**: WireGuard und IPsec sind nach Neuinstallation deaktiviert, bis sie in der WebGUI konfiguriert werden; bestehende Konfigurationen bleiben erhalten.

Die umgesetzten Phasen 0–33 sind in [docs/OPERATIONS.md](docs/OPERATIONS.md),
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) und
[docs/CAPABILITIES.md](docs/CAPABILITIES.md) dokumentiert.
