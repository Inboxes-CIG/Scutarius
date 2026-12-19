# Scutarius – Agenda

Stand: nach Phase 25 (Scutarius 0.0.1_dev)

## Offen

- [ ] **WireGuard Interface-MTU**: MTU pro WireGuard-Interface im GUI-Formular
  (Anlegen/Bearbeiten) konfigurierbar machen, im State optional speichern,
  validieren (z. B. 576–65535 bzw. sinnvoller Bereich) und beim Apply in
  `wg-quick`/Interface-Konfiguration setzen (`MTU = ...`), inklusive Tests,
  Doku und Cleanup. Vom Nutzer auf die Agenda gesetzt.
- [ ] **OpenConnect-Feinschliff**: LDAP-/AD- und RADIUS-Benutzerzuordnungen
  sowie TOTP-Einträge bearbeitbar machen; optional lokale Benutzer umbenennen.
- [ ] **WireGuard-Feinschliff**: Komfort-Key-Rotation (neues Schlüsselpaar per
  Button), Import/Export und Sichtbarkeit der Key-Felder für Read-only-Rollen
  prüfen.
- [ ] **Backup & Restore**: optional zeitgesteuerte Backups bzw.
  Retention-Policy ergänzen.

## Erledigt

Die umgesetzten Phasen 0-25 sind in [docs/OPERATIONS.md](docs/OPERATIONS.md),
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) und
[docs/CAPABILITIES.md](docs/CAPABILITIES.md) dokumentiert.
