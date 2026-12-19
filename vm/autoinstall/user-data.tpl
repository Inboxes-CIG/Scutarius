#cloud-config
# ============================================================================
# Ubuntu Server autoinstall for the "fw01" firewall VM.
# Generated from user-data.tpl by scripts/build-vm.ps1 - do not edit by hand.
# ============================================================================
autoinstall:
  version: 1

  locale: en_US.UTF-8
  keyboard:
    layout: de
    variant: nodeadkeys
  timezone: Europe/Berlin

  identity:
    realname: Firewall Admin
    # "admin" is reserved by Ubuntu/subiquity, therefore fwadmin.
    username: fwadmin
    hostname: fw01
    # __VM_PASSWORD__ is a random value generated per build by build-vm.ps1.
    password: "__VM_PASSWORD__"

  ssh:
    install-server: true
    allow-pw: true
    authorized-keys:
      - __SSH_PUBKEY__

  storage:
    layout:
      name: direct
      match:
        size: largest

  # WAN (NAT) via DHCP, LAN static with predictable interface names.
  # Interfaces are matched by MAC because VirtualBox device names may vary.
  network:
    version: 2
    ethernets:
      wan0:
        match:
          macaddress: "__MAC_WAN__"
        dhcp4: true
        set-name: wan0
      lan0:
        match:
          macaddress: "__MAC_LAN__"
        dhcp4: false
        addresses:
          - 192.168.56.10/24
        set-name: lan0

  packages:
    - openssh-server
    - curl
    - ca-certificates

  late-commands:
    # Passwordless sudo for the admin account during provisioning.
    # install.sh keeps it enabled on purpose (lab appliance) - see docs/OPERATIONS.md.
    - curtin in-target -- bash -c 'echo "fwadmin ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/90-fwadmin; chmod 440 /etc/sudoers.d/90-fwadmin'
    - curtin in-target -- systemctl enable ssh

  updates: security
