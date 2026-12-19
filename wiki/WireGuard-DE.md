# WireGuard (Deutsch)

[English](WireGuard-EN.md) · [Installation](Installation-DE.md) · [Zum Wiki-Start](Home.md)

![WireGuard-Seite](assets/wireguard.png)

## Standardzustand

**WireGuard ist nach einer Neuinstallation deaktiviert.** Der Installer fragt
keine WireGuard-Einstellungen ab. `wg0` wird mit den Standardwerten
(`10.10.0.0/24`, UDP `51820`) nur als deaktivierte Basiskonfiguration angelegt;
`wg-quick@wg0` läuft nicht, es gibt keine Firewall-Freigabe und keine
WireGuard-Forwards. Bestehende Konfigurationen bleiben beim Re-Provisioning
unverändert aktiv.

## Aktivieren und konfigurieren

1. In der WebGUI **WireGuard** öffnen.
2. Ein Interface aktivieren oder neu anlegen (`wg0`…`wg999`: eigenes Netz,
   UDP-Port, Endpoint, optional MTU 576–65535).
3. Peers mit Name, Interface, Full- oder Split-Tunnel, optionalem Preshared
   Key und optionalem eigenen Schlüsselpaar anlegen.
   Client-Adressen werden automatisch vergeben.
4. Client-Konfiguration herunterladen oder QR-Code mit der WireGuard-App
   scannen.

Beim Aktivieren werden Schlüssel erzeugt, `/etc/wireguard/<name>.conf` und
Key-Dateien geschrieben, `wg-quick@<name>` gestartet und Firewall/NAT
aktualisiert.

## Funktionen

- Mehrere Interfaces mit eigenen Netzen, Ports und Endpoints; `wg0` ist das
  Standard-Interface und kann nicht gelöscht werden.
- Pro Interface: Public-/Private-Key setzen oder vorhandene Schlüssel
  behalten; Private Key allein leitet den Public Key ab.
- **Schlüssel rotieren** per Button für Interface und Peer (bestehende
  Client-Konfigurationen müssen danach neu importiert werden).
- **JSON-Import/Export** der vollständigen Konfiguration inkl. Schlüssel
  (Export enthält Geheimnisse sicher aufbewahren).
- Pro Peer: Full Tunnel (`0.0.0.0/0`, `::/0`) oder Split-Tunnel mit eigenen
  Netzen/DNS; das VPN-Netz wird automatisch ergänzt.
- **Read-only-Rollen** sehen keine Schlüssel-Felder, Client-Konfigurationen,
  QR-Codes, Export/Import oder Änderungsaktionen; der Config-Download wird
  abgelehnt.

## Manuell prüfen

```bash
sudo wg show
sudo wg show wg0 dump
sudo cat /etc/wireguard/wg0.conf
sudo systemctl status wg-quick@wg0
sudo nft list ruleset | grep 51820
```
