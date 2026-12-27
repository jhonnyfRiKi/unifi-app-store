# UniFi App Store

Install **one app at a time** on your UniFi gateway. Already installed? [Update from the menu](#update-unifi-app-store).

A fork of [UniFi App Store](https://github.com/jcastro/unifi-app-store) by Jonatan Castro. It replaces the Tailscale app with a **Headscale server**, so the gateway hosts the control server for your own VPN.

[1.8.0 · Stable](https://github.com/jhonnyfRiKi/unifi-app-store/releases/tag/v1.8.0)  [![Installer checks](https://github.com/jhonnyfRiKi/unifi-app-store/actions/workflows/checks.yml/badge.svg?branch=main&event=push)](https://github.com/jhonnyfRiKi/unifi-app-store/actions/workflows/checks.yml)

![UniFi App Store catalog showing AdGuard Home, Headscale, Movistar Triple VLAN and StopLiga](https://raw.githubusercontent.com/jhonnyfRiKi/unifi-app-store/main/docs/screenshots/choose.png)

## Quick start

Back up UniFi and [check compatibility](COMPATIBILITY.md) first. UniFi Network must run on the gateway. This community installer runs as root and may affect your warranty.

**1.** Open **UniFi Network → Devices → your gateway → Settings → Debug**. SSH can stay off.

**2.** Paste this command and press **Enter**.

```sh
( installer=$(curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 60 https://raw.githubusercontent.com/jhonnyfRiKi/unifi-app-store/v1.8.0/install.sh) && bash -c "$installer" )
```

**3.** Choose an app, review its options and select **Continue → Install**.

Use **↑ ↓** to move, **Space** to toggle, **Tab** to jump to Continue and **Enter** to select.

## Tested gateways

| Gateway | UniFi OS | UniFi Network |
| --- | --- | --- |
| [UCG Fiber](TESTING.md#ucg-fiber-results) | 6.0.19 | 11.1.61, 11.1.65 |
| [UniFi Express 7 (UX7)](TESTING.md#unifi-express-7-results) | 5.2.17 | 10.6.111 |

These results come from the original project. **Headscale has not been tested on a gateway yet.** [See the test scope](TESTING.md#gateway-results).

## Catalog · 4 apps available

| App | Type | Getting started |
| --- | --- | --- |
| 🛡️ [AdGuard Home](https://github.com/jhonnyfRiKi/unifi-app-store/blob/main/docs/installation.md#adguard-home) | DNS | Block ads on one device. Type **a**, press **Enter** and choose **Test on this computer only**. |
| 🔗 [Headscale](https://github.com/jhonnyfRiKi/unifi-app-store/blob/main/docs/headscale.md) | VPN | Host the control server for your Tailscale clients. Requires a domain and TCP 443 on a public IPv4 address, or a reverse proxy. ARM64 and x86-64 only. |
| 📺 [Movistar Triple VLAN](docs/movistar.md) | ISP | **Experimental · Spain.** Requires Movistar Internet on VLAN 6. Choose TV, phone or both. |
| 🔀 [StopLiga](docs/stopliga.md) | VPN | Send affected IPs through an existing UniFi VPN. Requires a local UniFi API key. |

Select an installed app to manage its settings or remove it.

**AdGuard defaults** to all eligible networks. Guests can reach the login screen if UniFi allows it. Save the dashboard URL and password during setup.

[Suggest another app](https://github.com/jhonnyfRiKi/unifi-app-store/issues/new?title=App+suggestion+%C2%B7+) · [Add an app](ADVANCED.md#add-an-app)

## Update UniFi App Store

The store and every installed app check for stable updates every 24 hours and install them automatically by default.

Reopen the menu from **Debug** or SSH on your gateway.

```sh
unifistore
```

If the shortcut is unavailable, run `/data/ucg-fiber/current/open`.

- **Turn updates on or off** — Choose **Preferences → Automatic updates → Enable** or **Disable**. One switch covers the store and all installed apps.
- **Update now** — Choose **Maintenance → Check for store updates → Update**. StopLiga and Movistar update with the store. To update AdGuard Home or Headscale now, open the app and choose **Check for updates**.
- **Coming from 1.7.7 or earlier with StopLiga or Movistar?** Run [Quick start](#quick-start) once and choose **Updates → Update and keep selected apps and data**. If the two old settings differed, enable automatic updates after upgrading.
- **Coming from the original store with Tailscale?** This fork does not take over that installation. [Remove Tailscale with the original store first](https://github.com/jhonnyfRiKi/unifi-app-store/blob/main/docs/headscale.md#coming-from-the-tailscale-app).

Your apps and settings stay in place. Services may restart briefly. [See the update menu](https://github.com/jhonnyfRiKi/unifi-app-store/blob/main/docs/maintenance.md#update-the-manager).

[Visual guide](https://github.com/jhonnyfRiKi/unifi-app-store/blob/main/docs/README.md) · [Recovery](https://github.com/jhonnyfRiKi/unifi-app-store/blob/main/docs/recovery.md) · [Test results](TESTING.md#gateway-results) · [Report a result](https://github.com/jhonnyfRiKi/unifi-app-store/issues/new?template=gateway-test.yml) · [Changelog](https://github.com/jhonnyfRiKi/unifi-app-store/blob/main/CHANGELOG.md)
