# Apps and updates

Open Debug or local SSH and run the installed menu. It works offline.

```sh
unifistore
```

If the name is taken, the gateway is read-only or you have an older version, run `/data/ucg-fiber/current/open` instead. Setup and manager updates leave existing commands alone.

## Add another app

Choose an **Available** app, review its settings and select **Install**. The local menu sets up one app at a time. Existing apps keep running. AdGuard Home and Headscale downloads need internet access.

![Add an app](screenshots/add.png)

## Manage installed apps

Select an **Installed** app to open its settings. **Esc** goes back in interactive menus and cancels confirmations. In the catalog it clears a search without quitting. Use **q** or **Exit** to quit. When the terminal reports a new size, the menu adjusts without losing your selection.

Removal options appear in red when colors are enabled. Confirmations start on **Cancel**. Deleting the last app also removes the manager.

On UniFi Debug consoles that report no size, the menu measures the screen when it opens. Reopen `unifistore` if that console changes size. If the console does not respond, use the numbered options.

![Installed apps](screenshots/menu.png)

| Task | Menu |
| --- | --- |
| Check installed services | **Status and diagnostics** |
| Show versions, warnings and technical results | **Status and diagnostics → Details** |
| Find the dashboard URL | [AdGuard Home](screenshots/adguard-menu.png) → **Dashboard URL and sign-in** |
| Pause filtering and keep the dashboard | **AdGuard Home → Remove DNS rules from port 53** |
| Resume filtering | **AdGuard Home → Enable DNS for configured networks** |
| Check VPN devices and routes | [Headscale](screenshots/headscale-menu.png) → **View status and devices** |
| Add a phone or computer to the VPN | **Headscale** → **Add a device** |
| Check TV and phone setup | [Movistar Triple VLAN](movistar.md) → **Check network setup** |
| Check the VPN policy | [StopLiga](stopliga.md) → **View policy and status** or **Sync now** |
| Update one app | **AdGuard Home** or **Headscale** → **Check for updates** → **Update** |
| Switch daily software updates on or off | **Preferences → Automatic updates → Enable** or **Disable** |

The UniFi cloud checks test connectivity. Confirm the site in [Site Manager](https://unifi.ui.com/).

Update AdGuard blocklists in the dashboard. Use the gateway menu to update the app itself.

## Change DNS networks

Select **AdGuard Home → Change DNS networks**. Toggle configured sources with **Space**, then **Continue → Apply**. To add a new source, back up your settings and reinstall AdGuard.

Keep the selection unchanged to [check DHCP](installation.md#check-dns-before-changing-dhcp) without applying changes. [Headscale DNS](headscale.md#dns) is separate.

## Change dashboard access

Open **AdGuard Home → Change dashboard access**. Enter a network number, an IPv4 address or `?` to list devices. Combine entries with commas, such as `1,E3`. Use `all` to allow eligible LANs, including guests where UniFi permits.

Keep a management device on the list. Reserve its IP and test from both allowed and excluded devices. Dashboard access does not change DNS filtering.

![Dashboard access](screenshots/access.png)

## Update the manager

Open `unifistore` and choose **Preferences → Automatic updates**. Select **Enable** or **Disable**. The menu refreshes and shows the saved setting for the store and all installed apps.

- **On** (default for new installations) checks for and installs verified stable releases every 24 hours. StopLiga and Movistar ship with the store. AdGuard Home and Headscale come from their official GitHub releases. Major version changes require review. Headscale moves up one minor version at a time.
- **Off** keeps manual updates available. DNS filtering, AdGuard list refreshes, StopLiga policy checks and offline recovery keep working.
- **Upgrading from 1.7.7 or earlier** with StopLiga or Movistar requires one run of [Quick start](../README.md#quick-start) and **Updates → Update and keep selected apps and data**. If the old settings differed, automatic updates start off. Choose **Enable** to opt in. Adding an app or running Repair keeps the current setting.
- **Manual update** — Choose **Maintenance → Check for store updates → Update**. For AdGuard Home or Headscale, choose the app and select **Check for updates**.

The installer verifies the package before stopping services. Changes to the menu alone keep apps running. An app restart may briefly interrupt service. UniFi can answer DNS queries without filtering while AdGuard restarts. Check DNS, the dashboard, Headscale and Site Manager afterward.

A manual rollback turns automatic updates off for everything so the rejected version stays uninstalled. Re-enable them when ready.

When running the downloaded installer, choose **Maintenance → Update and keep selected apps and data** to install that version. Older installations show this option under **Updates**.

### Upgrading an older DNS redirect

Versions 1.4.13 and earlier of the original store could redirect Tailscale DNS to AdGuard. This fork stops without changes if it finds that redirect. Remove it with the [original store](https://github.com/jcastro/unifi-app-store) first.

## Remove an app

Back up first. Select the app and confirm **Delete**. This erases its active data and disables rollback. Other apps and separate backups remain. Deleting Headscale also erases its users, devices and keys. Remove the port forward in UniFi yourself.

Deleting the last app removes the manager. The catalog stays open until you quit. Afterward use [Quick start](../README.md#quick-start).

To keep all settings, choose **Maintenance → Uninstall… → Uninstall and keep data**. This removes the shortcut. Run `/data/ucg-fiber/current/open` and select **Saved data → Restore saved apps and settings** to bring it back with your apps.

[Recovery](recovery.md) · [Visual guide](README.md)
