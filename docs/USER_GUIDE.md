# SoiréeHost user guide

SoiréeHost puts a website or an app from your Windows PC on the internet through Cloudflare Tunnel. Your PC opens the connection outwards, so no port is opened on your router or PC, and visitors never learn your home IP address.

This guide covers installing, publishing a first site, getting a permanent address, protection, updates, uninstalling, troubleshooting and known issues. For reporting a security problem, see [SECURITY.md](../SECURITY.md).

## Before you start

- **Windows 11, 64-bit (x64).** Other Windows versions are not tested or supported.
- **Administrator permission** for installing, repairing, updating and uninstalling. Windows asks for it each time; nothing else needs it.
- **Something to publish:** a folder of web files (for example an `index.html`), or an app already running on your PC on a port such as 3000 or 8080.
- **For a permanent address:** a domain on Cloudflare and a free Cloudflare account. Without one you can still share a site through a temporary link.

## Install

1. Download `soireehost.exe` and `SHA256SUMS` from the [releases page](https://github.com/TheAlsaadi/SoireeHost/releases). Take the newest full release. If there is none yet, take the newest one marked **Pre-release**. Keep `soireehost.exe` in your Downloads folder.
2. Recommended: check the file. In PowerShell, go to your Downloads folder and run:

   ```powershell
   (Get-FileHash .\soireehost.exe).Hash
   ```

   The result must match the line for `soireehost.exe` in `SHA256SUMS` (the letters may differ in case). If it does not match, delete the file and do not run it. If you have the GitHub CLI, this also shows that the project's own CI built the file:

   ```powershell
   gh attestation verify soireehost.exe --repo TheAlsaadi/SoireeHost
   ```

3. Double-click `soireehost.exe`.
4. The **Install SoiréeHost** window lists every change it makes to Windows: the program in `Program Files\SoireeHost`, three services, two firewall rules that block incoming connections, a settings folder in `ProgramData\SoireeHost`, an entry in Settings > Apps, and the icon at sign-in. Choose **Install**, then **Yes** when Windows asks for permission.
5. The window closes and SoiréeHost opens.

If it says it **cannot install from this folder**, other accounts can change files in the folder you ran it from. Move `soireehost.exe` to your Downloads folder and run it from there.

To open SoiréeHost again later, use its icon in the notification area (it may be behind the **^** arrow on the taskbar) and choose **Open SoiréeHost**. The icon is a champagne coupe on a dark plum tile; when your sites are not online, the coupe is an empty grey outline. Hover over it for the status in words. Setup does not add a Start menu entry. Closing the window does not stop your sites.

## What the Windows prompts mean

| Prompt | When | What to do |
| --- | --- | --- |
| **Windows protected your PC** (SmartScreen) | You run a downloaded `soireehost.exe` | The releases are not code-signed yet, so Windows cannot confirm who published the file. Check it first (step 2 above), then choose **More info**, then **Run anyway**. |
| **Do you want to allow this app to make changes to your device?** | Install, update, repair, uninstall | These change services and protected folders, so they need administrator permission. Windows may show the publisher as unknown, for the same reason. Choose **Yes** only if you started the action yourself. If you choose **No**, nothing changes. |

Everyday use, such as adding or changing a site, does not ask for administrator permission. If a prompt appears that you did not cause, choose **No**.

## Put your first site online

The first time it opens, SoiréeHost shows **Put your first site online**:

1. **Choose what to publish:** a folder of files, or an app running on this PC. Start the app first, then pick its port from the list. (**Add site** also lets you type a port.)
2. **Choose how it goes online** (see the table below).
3. **Go live.**

| | Quick share link | My own domain (tunnel token) |
| --- | --- | --- |
| Address | A temporary `trycloudflare.com` address | A hostname on your domain, such as `blog.example.com` |
| You need | Nothing else | A domain on Cloudflare, a free Cloudflare account and a [tunnel token](#a-permanent-address-on-your-own-domain) |
| How long it lasts | Changes whenever the tunnel restarts, for example after your PC restarts | Stays the same |
| Use it for | Testing, or showing someone a site | A site people come back to |

Either way, the site is public: anyone with the address can reach it.

**My own domain** can be chosen here only after a tunnel token is saved. To set one first, choose **Skip and open SoiréeHost** and follow [A permanent address](#a-permanent-address-on-your-own-domain). A site added on this first screen has no hostname yet: add one with **Edit site**.

With a quick share link, the site's details show the address, with **Copy address**, **Show QR code** (for a phone) and **Open in browser**. Up to four sites can be shared this way at once. To start or stop a link later, use **Share with a temporary link** or **Stop sharing** in the site's details.

To add more sites later, use **Add site** on the Sites page, or drop a folder onto the window.

### What SoiréeHost will not publish

Some folders are refused, so a mistake cannot expose your files: `Windows`, `Program Files`, `ProgramData`, the `Users` folder and each user's own profile folder (folders inside it, such as Documents, are fine), `AppData`, `.ssh`, and system folders at the root of a drive. A folder that links somewhere outside it is refused too. Inside a site's folder, hidden files such as `.env`, `.git`, private keys and backups are never served. A folder without an index page shows "not found" unless you turn on **List files in folders without an index page** for that site.

### Publishing an app

A proxy site forwards visitors to an app on your PC, for example `http://localhost:3000`. It can reach apps on this PC only, not other devices on your network. If the site shows **Port 3000 is not answering**, start your app, then check again.

SoiréeHost guards the way in to your app and keeps damage contained if the app is broken into, but it cannot fix flaws inside the app itself. Keep the app up to date.

## A permanent address on your own domain

This needs a domain whose DNS is on Cloudflare.

1. In SoiréeHost, open **Settings > Tunnel token** and choose **Open the Cloudflare dashboard**.
2. In Cloudflare Zero Trust, go to **Networks > Tunnels** and create a tunnel of type **Cloudflared**. Give it a name.
3. Cloudflare shows install commands containing a long token. Copy only the token, paste it into **Tunnel token** in SoiréeHost, and choose **Save token**. SoiréeHost stores it encrypted and never shows it again.
4. Back in Cloudflare, add a **public hostname** for the tunnel, for example `blog.example.com`. For its service, enter the address SoiréeHost shows under **In Cloudflare, give each public hostname this service** (use **Copy service address**).
5. In SoiréeHost, edit the site and enter the same hostname under **Hostnames for a permanent address**.

The site's details then show **Serving through your tunnel**. Requests for any hostname that is not one of your sites get "not found".

## Protection

A site's details show its protection settings:

- **Firewall** (the OWASP Core Rule Set): **Block attacks** is the default and recommended. **Detect only** logs attacks but lets them through; **Off** removes the firewall for that site. Change it with **Edit site**. SoiréeHost asks you to confirm before it weakens protection, and the Security page lists every site where it is weakened.
- **Rate limit:** by default each visitor may make 300 requests a minute to a site.
- **Upload limit:** by default 10 MB per request; larger uploads are refused. With the firewall in **Block** mode, form and other text data over 128 KB in one request is also refused. Uploaded files do not count as text.
- **Security headers:** sent on every response by default, so browsers do not frame your site, guess file types or leak page addresses.

**Edit site** has no fields for the rate limit, the upload limit or the headers.

The **Security** page shows what protects your PC and sites right now. The **Activity** page lists requests as they arrive, including those the firewall blocked; choose one to see why. Text from visitors is shown exactly as sent and never run. Logs hide the values after `?` in an address but keep the path, so a secret that is part of the path, such as the code in a password-reset link, stays readable in the logs for up to 30 days.

**Take everything offline** (at the top of the window, or in Settings) stops all tunnels at once, so no site can be reached from the internet. Switch it off to bring sites back.

## Settings and backups

- **Backups > Export settings** saves your sites and settings to a file. The tunnel token is never included. **Import settings** brings them back.
- **Backups > Earlier versions** keeps the last ten versions of your settings; **Restore** goes back to one.
- **Start at sign-in** keeps the SoiréeHost icon in the notification area after you sign in. Your sites are served by Windows services either way, even when the window and icon are closed.
- Changes to settings are recorded in a change history. **Security > Change history** says whether its entries still check out; it does not list them. Every entry is chained to the one before it, and SoiréeHost keeps a copy of the latest entry in its encrypted store. A changed, removed or cut-off entry, a deleted history and a rewritten one are all found and reported on that page, and SoiréeHost keeps working. The check cannot stop someone with full control of the PC (administrator or SYSTEM rights): they could also forge the saved copy, or delete the history and the copy together, which looks like a new install. See [Known issues](#known-issues).

## Updates

SoiréeHost checks GitHub once a day for a new version, and sends nothing about you or your sites. Under **Settings > Updates** you can choose **Check now**, or turn the daily check off (SoiréeHost asks you to confirm).

A new version is downloaded first. When it is ready, choose **Install update**. Windows asks for permission, and your sites stop for about a minute while the new version starts. Expect quick share links to change. SoiréeHost checks that the update is signed with the project's key and newer than the version you have; an update that fails a check is refused. If the new version does not start, the previous one is put back automatically.

**Release candidates** (versions ending in `-rc.1` and so on) are offered the next full release, not later candidates. To move to a later candidate, download it and run it over the one you have. While no full release exists, an update check on a candidate reports **Could not reach GitHub**; this is expected.

## Uninstall

Open Windows **Settings > Apps > Installed apps**, find SoiréeHost, and choose **Uninstall**.

- By default your settings, tunnel token and logs are kept in `ProgramData\SoireeHost`, so a later install picks up your sites again.
- Tick **Also remove settings, the tunnel token and logs** to remove everything.

A file that is still in use is removed the next time you restart the PC.

## Doctor

**Doctor** in the left rail checks SoiréeHost from end to end when you open it, and again when you choose **Check again**. It only looks: nothing changes unless you choose a fix.

- Each check says **OK**, **Note** (a choice you made that lowers protection, shown so it is not forgotten), **Problem**, or **Could not check**.
- A fix is one button that does one thing, such as **Repair**, **Stop serving** or **Turn on blocking**. It first tells you what it will do. Changes that weaken a protection are never offered as a fix: Doctor opens the right setting and you decide there.
- **Details** shows the technical part, such as a rule number or the service a check is about.
- Doctor connects nowhere outside this PC. It cannot tell whether your site is reachable from the internet; it checks the tunnel's own connection count instead.
- Under **Updates**, Doctor also tells you if an update did not finish. This covers three cases:
  - an update stopped part way;
  - it left files behind in the program folder;
  - Settings > Apps shows a different version from the one running.

  **Repair** puts it right. While an update is being installed, Doctor says so and suggests checking again in a few minutes.

## Connect an AI app

If you use an AI app that supports MCP, such as Claude Desktop or Claude Code, it can ask SoiréeHost what is going on ("why is my blog down?") and take a site offline for you. SoiréeHost contains no AI and sends nothing itself: your AI app starts SoiréeHost's MCP server on this PC and talks to it directly.

1. In **Settings**, under **Connect an AI app**, turn on **Let an AI app on this PC connect**. SoiréeHost tells you what that allows and asks you to confirm. It is off after every install and repair.
2. Choose **Copy settings** and add the text to your AI app's MCP settings (for Claude Desktop, its `claude_desktop_config.json`). It runs `C:\Program Files\SoireeHost\soireehost.exe mcp`. SoiréeHost never edits another program's files.
3. Restart the AI app.

What the AI can do:

- **Read**: status, sites and their settings, Doctor's checks, settings history, the audit log, whether the tunnel token is set (never the token), and summaries of the logs: how many requests each site answered with each status code, and how often each firewall rule matched. It never sees a visitor's request, address, browser or page path, so a visitor cannot write instructions to it.
- **Lower exposure, on its own**: stop serving a site, stop a quick share, take everything offline. Each is recorded in the audit log as coming from MCP.
- **Ask for anything else**: serving a site again, a new or changed site (including its firewall, headers and limits), a quick share, going back online, removing a site or rolling back settings. These wait under **Waiting for your approval** in Settings, and the tray says when one waits. **Approve** asks you to confirm exactly as the same change would anywhere else in SoiréeHost. A request expires after 10 minutes; at most five wait at once.
- **Never**: set or read the tunnel token, import or export settings, anything about updates, setup, repair or uninstall, or turn MCP on or off.

The AI app's company sees whatever the AI reads: site names, settings, status, Doctor's results and the log summaries. Turn the switch off to stop it; that closes the connection at once.

## Troubleshooting

Start with the status line at the top of the window and the site's details. They name most problems.

**Repair** restores the installed program's parts. Its button appears only when SoiréeHost finds that it is needed: in **Settings > About** for the tunnel program, and in **Settings > Updates** after an update that did not finish. Windows asks for permission.

### Connection and sites

| What you see | What to do |
| --- | --- |
| **Not connected: SoiréeHost's service is not answering** | Wait a minute after starting the PC. If it stays, restart the PC. If it still stays, look in [Event Viewer](#event-viewer) and open an issue with what it shows. |
| **Offline: you switched everything off** | Choose **Bring sites back online**. |
| **Offline: the tunnel program needs repair**, or **The tunnel program is missing or changed** | Choose **Repair** in Settings. SoiréeHost will not start a tunnel program that differs from the copy built into it. |
| **Offline: tunnel disconnected since** a time | Check that the PC's internet connection works. |
| **Not online: no site has a working address yet**, or **Served on this PC only** | Choose **Share with a temporary link** in the site's details, or set a tunnel token and give the site a hostname. |
| The quick share link stopped working | Quick share links change when the tunnel restarts. Copy the new address from the site's details. |
| **Port N is not answering** | Your app is not running, or listens on another port. Start it and check again. |
| A site shows "not found" for a page you expect | The file may be hidden (its name starts with a dot) or private (a key or a backup), or the folder has no index page. On your own domain, check that the hostname is listed for the site. |
| A visitor's request is blocked | Open **Activity** and choose the request to see which firewall rules fired. If it is a false alarm, you can set that site to **Detect only**, which weakens its protection. |
| A large form or upload is refused | See the limits under [Protection](#protection). |

### Updates

| What you see | What to do |
| --- | --- |
| **An update did not finish**, or **An update stopped part way** | Choose **Repair** in **Settings > Updates**. It finishes the update or puts the previous version back. |
| **Could not reach GitHub** | Check your internet connection. SoiréeHost tries again the next day. On a release candidate with no full release yet, this is expected. |
| **An update was found but failed its checks**, or **The update failed its checks** | Nothing was installed. If it repeats, report it privately (see [SECURITY.md](../SECURITY.md)). |
| **The new version did not start, so the previous version was restored** | Install the update again. If it repeats, open an issue. |

### Install, repair and uninstall

| What you see | What to do |
| --- | --- |
| **Windows did not get permission, so nothing changed** | Try again and choose **Yes** at the Windows prompt. |
| **SoiréeHost cannot install from this folder** | Move `soireehost.exe` to your Downloads folder and run it from there. |
| **Another SoiréeHost setup is running** | Wait for it to finish, then try again. |
| **A newer SoiréeHost is already installed** | Use the installed one. To install an older version, uninstall first. |
| **Repair and updates run from the installed SoiréeHost only** | Open SoiréeHost from its notification area icon, not from a downloaded file. |
| **SoiréeHost was uninstalled, but a service did not stop** | Your settings were kept. Restart the PC and uninstall again to remove them. |
| **Setup did not finish** | Try again. If it fails again, look in [Event Viewer](#event-viewer). |

### Event Viewer

**Windows Logs > Application** has entries from sources whose names start with `SoireeHost` (for example `SoireeHost Setup`) that can say why something failed.

For other problems, open an issue on GitHub with your SoiréeHost version (**Settings > About**), your Windows version and the steps that cause it. For a security problem, use the private route in [SECURITY.md](../SECURITY.md) instead.

## Known issues

- No independent security review or paid audit has been done.
- Private sites (Cloudflare Access) are not part of 1.0. Every site you publish is public.
- The change history shows tampering with the file, not tampering by someone with full control of the PC (see [Settings and backups](#settings-and-backups)). Protecting a PC against its own administrator is outside what SoiréeHost does.

Fixed since 1.0.0-rc.1 (the [release candidate's notes](release-notes/v1.0.0-rc.1.md) list them as known issues): the seven Medium findings of the project's own review, SE-02, SE-04, SE-06, SE-08, SE-09, SE-13 and SE-15, and UPD-1, where an update could be rolled back although nothing was wrong with it. If you run the release candidate, update to the next version to get them.
