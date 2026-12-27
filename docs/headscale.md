# Headscale

Host the control server for your own VPN on the gateway. Your devices use the official Tailscale apps and connect to your server instead of a Tailscale account.

The gateway runs the server only. **It does not join the VPN**, so it does not share your LAN or act as an exit node. A computer or NAS on your network can do both.

> Headscale has not been tested on UniFi hardware yet. [See the test scope](../TESTING.md#headscale).

## Before you start

- An ARM64 or x86-64 gateway. Headscale has no official 32-bit ARM build.
- A domain name such as `vpn.example.com` that points to your public IP. Update it if your IP changes.
- Tailscale 1.80 or later on your devices.
- One way to reach the server over HTTPS.

| Option | What you need |
| --- | --- |
| Port forward to the gateway | A public IPv4 address with TCP 443 free. It does not work behind CGNAT. Headscale requests and renews a Let's Encrypt certificate. |
| Your own reverse proxy | A proxy on your LAN with a certificate and WebSockets enabled. |

## Set the public address

1. Install **Headscale**. Choose **Later** to install it without public access, or **Set it up now**.
2. Enter the address and review the settings. Keep the suggested local port unless it is in use.
3. In UniFi Network, forward **WAN TCP 443** to the gateway LAN IP and local port shown on screen, normally **10443**. With zone-based rules, also allow **External → Gateway** for that local port. The installer never changes your firewall.
4. Choose **Check public address**. If it fails, open `https://vpn.example.com/health` from mobile data. Some gateways cannot open their own public address.

![Headscale setup](screenshots/headscale.png)

The names of your devices use a separate domain, `tailnet.internal` by default. It cannot contain the public address of the server.

## Add a device

Open [the menu](maintenance.md) and choose **Headscale → Add a device**. Create a user the first time.

- **One-time key** for computers and servers. Install Tailscale on the device and run the command shown. The key adds one device and expires in one hour.
- **Browser code** for phones and tablets. In the Tailscale app, choose the option to use a custom control server and enter your address. Copy the code from the browser into the terminal.

![Headscale menu](screenshots/headscale-menu.png)

By default every device can reach the others. To restrict access, save a [Headscale policy](https://headscale.net/stable/ref/policy/) as `/data/ucg-fiber/hs/policy.hujson` and run `systemctl restart ucgf-headscale`. An invalid policy stops the service.

## Share your LAN or an exit node

1. On a Linux device in your network, [enable IP forwarding](https://tailscale.com/kb/1019/subnets).
2. Run `tailscale set --advertise-routes=192.168.1.0/24`, or `tailscale set --advertise-exit-node`.
3. Choose **Headscale → Approve networks and exit nodes**, select the routes and choose **Save**.

Every device in the VPN can use an approved route unless your policy restricts it. Linux clients also need `tailscale set --accept-routes`.

## Check the server

**View status and devices** shows the address, users, devices and routes waiting for approval. To remove a device, choose **Remove a device**. It loses access at once.

**Turn off public access** closes the listener and keeps users, devices and keys. Remove the port forward yourself.

## DNS

Headscale resolves the names of your devices only. The rest of their DNS stays unchanged. AdGuard selections apply to your local networks, not to VPN devices.

## What depends on other services

- Devices that cannot connect directly use the [public relays run by Tailscale](https://tailscale.com/docs/reference/derp-servers). Traffic stays encrypted between your devices.
- The server downloads the relay list at startup. A bundled copy lets it start without internet.
- Let's Encrypt receives your domain name and the contact email if you add one. Certificates appear in public logs.

## Updates and backups

The store installs stable releases and moves up one minor version at a time. It saves the database before a new version starts. A rollback also returns users and devices to that backup.

Back up `/data/ucg-fiber/hs` outside the gateway and keep it private. It holds the server identity. Without it, every device must join again.

## Coming from the Tailscale app

This fork does not convert an installation that has the Tailscale app. It stops without changes.

1. Open the original store and [delete Tailscale](maintenance.md#remove-an-app). Other apps can stay.
2. Remove the old gateway from [Machines](https://login.tailscale.com/admin/machines).
3. Run [Quick start](../README.md#quick-start) and install Headscale.

[Recovery](recovery.md) · [What the installer changes](security.md) · [Headscale documentation](https://headscale.net/stable/)
