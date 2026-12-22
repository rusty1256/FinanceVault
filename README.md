# FinanceVault

A self-hosted, password-locked household budget that replaces a budgeting spreadsheet, packaged as a Docker container for Unraid.

## Features

- **Sections, groups and items.** Each item has an amount and a frequency, and the app works out the week, month, quarter and year figures. Groups (e.g. *Family car* inside *Transport*) have their own subtotals and can be collapsed.
- **Spending log.** Tap **+** (the middle button at the bottom on a phone) to record what a bill actually came to or what a shop cost. The Spending card compares each month with the budget, per section and item, and each item's details list its logged amounts.
- **Actual vs budget.** Once you log an item, its row shows the average actually spent per billing period over the last 12 months, with ▲ red when running over the budget, ▼ green when under, or ● within 3%. The item's details offer **Use as budget** to replace a guesstimate with the real average.
- **Fixed or variable.** Tick **Fixed** under an item's frequency and its monthly amount counts in Spending automatically every month from then on. Leave it unticked for bills that vary and log what they actually cost. Logging against a fixed item replaces the automatic amount for that month.
- **Tags that skip totals.** In Settings, tick **Leave out of totals** on a tag. Items with that tag still show in their section (struck through), but are not added to any totals, budgets or automatic Spending.
- **Cancelled items.** Tag an item **Cancelled** to keep its values and history but leave it out of every total and hide it. Tick **Show cancelled items** in Settings (per device) to see them again. Any tag can be made a cancelled tag in Settings.
- **Desktop navigation.** On a computer a slim rail down the left switches between the same four views as the phone: **Overview**, **Budget**, **Plan** and **Stocks**, with **+** (log spending, or add a trade on Stocks), Settings and Lock at hand. Budget shows a row of buttons that jump to each section and highlight the one you are reading.
- **Budget you read, then edit.** On a computer the budget tables are read-only: click a row (or press Enter) and a panel opens on the right to edit it, with notes, tags, price history and logged spending. **+ Add item** and **⋯** (rename, add a group, move or delete) sit on each section. Pick which of Week, Month, Quarter and Year to show, and use **Find an item** to filter.
- **Settings in sections.** Sign-in & people, Preferences (auto-lock, fingerprint, start screen), Tags, Backups & history, Import & export, and About, which shows the version (e.g. v1.42), when it was built and the exact code it is running. The version also shows at the foot of the desktop rail, and each image is tagged with it (`ghcr.io/rusty1256/financevault:1.42`) as well as `latest`.
- **Phone layout.** On a phone the page splits into four views on a bottom bar: **Overview** (this month, what's due, where it's going, your shares), **Budget** (search and Review at the top, sections as an easy-to-read list), **Plan** (what's needed each week or month, transfers and income you tap to change, accounts and tags) and **Stocks**, with **+** in the middle (log spending, or add a trade on Stocks). The top has undo (press and hold to redo) and Settings; there is no Lock button, as closing the app locks it and it locks itself when idle. Tap an item, group or section to edit it. Settings → **Start screen** chooses what opens after unlocking on each device, e.g. straight into **Log spending**.
- **Fingerprint unlock (Android app).** After unlocking with your password in the FinanceVault Android app, you can turn on fingerprint (or screen lock) unlock for that phone. The password itself is never stored: the app keeps the key derived from it, encrypted by the phone's secure hardware. Changing your password or adding a fingerprint turns it off.
- **Shares (ASX).** Record each purchase and sale (units, price, brokerage) and any dividends. FinanceVault shows what each holding is worth now, your gain or loss on the shares you hold, today's move, and what you've made from sales and dividends (**Sold + dividends**), in green or red. Prices update by themselves: the server fetches them from Yahoo Finance (about 20 minutes delayed) and keeps them for 15 minutes. Only the ASX codes leave your vault; how many you hold and what you paid stay encrypted. Set `SHARE_PRICES=off` to stop the server contacting Yahoo.
- **Dividends found for you.** Stocks lists the dividends your shares paid while you held them (from Yahoo's ex-dividend dates) that you haven't recorded, with the amount worked out from your units. **Add** one, **Add all**, or **Not this one** to hide it.
- **Tax time.** Stocks → **Open tax report** (or Settings → Import & export) gives a July–June summary: dividends split into unfranked, franked and franking credits (tax return item 11 S/T/U), capital gains with the 12-month discount (item 18 H/A/V, matching sales to the shares bought first), and spending by section and by tag. Record the franked % on each dividend (it is remembered per holding), or fill it in on the report. Download it as CSV. A summary to help, not tax advice.
- **Charts.** Overview shows spending for each of the last 12 months against the budget, and Stocks shows what your shares were worth over 1 year, 3 years or all time against what you paid. Hover for the figures, or **Show as table**.
- **Split a payment.** In Log spending, choose **Split between items** to put one payment (say a supermarket shop) across several items: give each part an amount and leave one blank for the rest. The parts stay together, so editing or deleting one does the whole payment. Statement imports offer **Split between items…** for any line.
- **Review your budget.** **Review** on the Budget page (and a note on the Overview) lists the items whose real spending over the last 12 months is more than 10% off their budget, with the difference a year. **Use** sets the budget to your average; **Keep** leaves it and hides the item until the average moves again; or tick several and update them together. Fixed-price items and items logged fewer than 3 times are left out.
- **Android app download.** Add the app's .apk in Settings → Sign-in & people, and anyone on your network (or Tailscale) can download it from `/app.apk`; the sign-in page shows a **Get the Android app** link. The file is kept in the data folder (`app/`), outside the image.
- **Import a bank statement.** Download a CSV from internet banking and choose it under Spending → **Import statement** (or Settings → Import & export). Payments are matched to your items by name, you check the list, and they are logged as spending. Pick an item for a payee once and it is remembered. Payments already logged are left out. The file is read in the browser and never sent to the server. Payees paid about the same amount at a steady interval (weekly to yearly) that aren't in your budget are listed as **Regular payments**, with **Add to budget** or **Not a bill**; unmatched payments are remembered (encrypted, 400 days) so this works across statements.
- **Bill rises.** When a monthly, quarterly or yearly bill is logged 10% or more above the one before, the Budget row shows ▲ bill +N% and the Overview lists it under **A bill went up**, with **Budget $X** to update the item and **OK** to hide it. No notification is sent.
- **Last month in review.** For the first week of each month the Overview shows the previous month: spent, under or over budget, left from income, entries logged and the sections that ran over. Dismiss it with ✕ (per device).
- **Bill reminders (Android app).** Settings → Preferences → **Bill reminders** chooses, per phone, which bills get a notification (by default, ones with a due date that are not fixed price), how many days before, the time, and whether amounts show. Bills already logged in Spending are skipped.
- **Drag to reorder.** On a computer, drag budget rows to reorder them or move them into another group or section, and drag a section by its ⠿ handle.
- **Light or dark.** Settings → Preferences → **Theme**, per device, or follow the device.
- **Text size.** Settings → Preferences → **Text size**: Normal, Large (115%) or Extra large (130%), per computer, for reading from further away. It enlarges the whole page. The phone layout stays at normal size.
- **Update notice.** The server checks GitHub for a newer image every 6 hours and shows it in Settings → About and on the rail. Set `UPDATE_CHECK=off` to stop it.
- **Offset table.** Compares what you actually transfer with what each bucket needs, alongside income and net.
- **By account.** Shows what each account (Joint, Personal, …) needs per week against what's transferred into it.
- **Overview.** Opens on this month: what you have spent against the budget, with a mark showing where you would expect to be by today, plus income and what is left over. Below are the bills due in the next 14 (or 60) days, where the money is going by section (with **Entries** for the full list), your shares, and the last 12 months. Give an item a *Next due* date and it rolls forward by the item's frequency once it passes.
- **Price history.** When an amount changes, the old price is recorded and the change is shown as ▲/▼ %.
- **Notes on each item** for policy numbers, references and the like. Click ☰ on the row.
- **Tags** with colours and a total for each tag.
- **Undo / redo.** Ctrl+Z / Ctrl+Y, or the ↶ ↷ buttons.
- **History.** Go back to any of the last 30 saved versions (Settings → History).
- **Several people, each with their own password.** Edits made at the same time on different devices are merged automatically.
- **Phone layout.** Can be added to the home screen.

## How the security works

- **Zero-knowledge.** The budget is encrypted in the browser with a random 256-bit data key (AES-256-GCM). Each person's password is turned, in the browser, into a key that locks a copy of that data key (PBKDF2-SHA256 600,000 iterations, then HKDF), plus a separate auth key.
  The server stores only ciphertext, the locked data keys and hashes of the auth keys. It never sees a password, a name or a figure: names are stored encrypted, and logins are looked up by a hash of the name.
- **Someone with the box still can't read it.** Full access to the Unraid server, the appdata share, the mirror folder or a backup file does not reveal the data without a password.
- **Wrong passwords are rate-limited.** After 5 failures an IP is locked out for 30 s, doubling each time up to 1 hour, plus a global limit. Unknown names get a believable response, so nobody can probe which names exist.
- **Setup is protected.** Until the first person is set up, a one-time setup code is printed in the container log.
- **Auto-lock.** After 10 minutes of inactivity (configurable), the page locks and wipes keys and data from memory.
- **HTTPS by default.** The server sends a strict Content-Security-Policy and no-store caching. The container runs as non-root on a read-only filesystem with no capabilities. There are no third-party packages.

**There is no password recovery.** If everyone forgets their password, the data cannot be decrypted. Use a password manager, and add a second person.

Removing a person stops them signing in. Anyone who still has an old backup file can open it with the password that was valid when it was made.

## Install on Unraid

### Option A: build on the server
1. Copy this folder to `/mnt/user/appdata/financevault-src`.
2. In the Unraid terminal, build the image:
   ```sh
   docker build -t financevault:latest /mnt/user/appdata/financevault-src
   ```
3. Copy the template:
   ```sh
   cp /mnt/user/appdata/financevault-src/unraid/my-FinanceVault.xml /boot/config/plugins/dockerMan/templates-user/
   ```
4. In **Docker → Add Container**, pick **FinanceVault**, set `TLS_SAN` to your server's IP (e.g. `192.168.1.10`) and click **Apply**.
5. Copy the **setup code** from the container log, open `https://<unraid-ip>:8443`, and create your login. Paste your spreadsheet cells into the Import box if you like.
   - **Moving from another server?** Choose *Restore from a backup file instead* and pick its `vault.json` (or a file from its `backups` folder). Only the setup code is needed: everyone keeps their existing name and password. A backup downloaded from Settings also works, but then you pick a name and password for it.
6. Settings → People → add your partner with a starting password, and ask them to change it under *Your sign-in*.

To update: rebuild (step 2), then click **Apply** on the container again.

### Option B: let GitHub build it (one-click updates)
1. Push this repo to GitHub. The workflow in `.github/workflows/docker.yml` builds `ghcr.io/<your-github-name>/financevault:latest` on every push to `main`.
2. On GitHub → your profile → Packages → financevault → Package settings, set visibility to **Public**. The image contains no personal data. Alternatively, keep it private and run `docker login ghcr.io` on Unraid.
3. In the template, set *Repository* to `ghcr.io/<your-github-name>/financevault:latest`. From then on, Unraid's normal **Check for updates / Update** works.

## Use a real certificate (recommended)

The self-signed certificate works, but browsers warn about it and password managers autofill it less reliably. Either of these is better:

- **Tailscale** (also gives safe access from your phone anywhere). Install the Tailscale plugin on Unraid, enable HTTPS certificates in the Tailscale admin console, then run:
  ```sh
  tailscale serve --bg --https=443 https+insecure://localhost:8443
  ```
  Open `https://<unraid-machine-name>.<tailnet>.ts.net` from any device on your tailnet.

  **Skip Tailscale at home (Android app).** Set the app's *Address on your home network* to `<server-ip>:8443`: on your home Wi-Fi it goes straight there, and asks you once to trust FinanceVault's own certificate. Optional: give FinanceVault the same ts.net certificate and there's no trust prompt; the app can then go straight to `<server-ip>:8443` on your home Wi-Fi (set it as the app's *Address on your home network*). FinanceVault shows that certificate only to connections asking for the ts.net name; browsers opening `https://<server-ip>:8443` still get the usual one. In the **User Scripts** plugin, add a script scheduled **Daily** (and run it once now):
  ```sh
  #!/bin/bash
  NAME=<unraid-machine-name>.<tailnet>.ts.net
  DIR=/mnt/user/appdata/financevault/tls
  tailscale cert --cert-file "$DIR/tailscale.crt" --key-file "$DIR/tailscale.key" "$NAME"
  chown 1000:1000 "$DIR/tailscale.crt" "$DIR/tailscale.key"
  ```
  `tailscale cert` only fetches a new certificate when the old one is close to expiring, and FinanceVault picks up new files within 10 minutes. Settings → About shows the certificate it is using.
- **Reverse proxy** (SWAG / Nginx Proxy Manager) with a real certificate on a local domain. Set `TLS=off` and `TRUST_PROXY=true`, and don't publish the container's port. If you do this, the proxy is the only HTTPS layer, so keep it on your LAN or VPN.

Never port-forward this to the internet.

## Backups

- `/data/vault.json` is the live vault. `/data/backups/` holds the last 30 versions (this is the in-app History). Everything is encrypted.
- **Get a copy off the server.** Map a folder that is synced elsewhere (a cloud-sync share, another machine, or a USB drive) to `/mirror` and set `MIRROR_DIR=/mirror`. Every save writes `vault.json` plus one dated copy per day (the last 30 days are kept). The files are encrypted, so any cloud storage is fine. The Appdata Backup plugin covering `appdata/financevault` works too.
- **Backup health.** Settings → Backups & history shows how many earlier versions the server holds, whether the mirror copy is up to date (or why it failed, with **Copy now** to retry), free space, and when you last downloaded a backup on that device. Once a week the browser also runs a **restore check**: it fetches the newest server backup and the off-server copy and opens them with your key to prove they would restore (nothing is changed; the server only stores the result). **Check now** runs it straight away. If the mirror stops working or a restore check fails, a dot appears on Settings.
- **Settings → Download encrypted backup** saves a portable copy. **Settings → Restore** accepts that file, a file from `/data/backups`, or one from the mirror folder.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `TLS` | `self-signed` | `self-signed`, `custom` (use `TLS_CERT`/`TLS_KEY`), or `off` (only behind an HTTPS reverse proxy) |
| `TLS_SAN` | — | Extra names for the self-signed cert, e.g. `192.168.1.10,tower.local`. Changing it makes a new cert on the next start |
| `TLS_CERT` / `TLS_KEY` | `/data/tls/*.pem` | Paths for `custom` |
| `TRUST_PROXY` | `false` | `true` behind a reverse proxy, so rate limiting sees real client IPs |
| `KEEP_BACKUPS` | `30` | Versions kept in `/data/backups` |
| `MIRROR_DIR` | — | Folder that receives an encrypted copy on every save |
| `MIRROR_DAYS` | `30` | Daily copies kept in `MIRROR_DIR` |
| `SHARE_PRICES` | `on` | `off` stops the server fetching share prices from Yahoo Finance |
| `UPDATE_CHECK` | `on` | `off` stops the server asking GitHub (every 6 hours) whether a newer version has been built |
| `PORT` | `8443` | Listen port |

The browser only allows the encryption API on HTTPS (or `localhost`). Plain `http://192.168.x.x` shows a "HTTPS required" page on purpose.

## Upgrading from the single-password version

Sign in with **your name** and the existing password. The vault is upgraded automatically: your name becomes your login, and you can add other people afterwards.

## Local development

```sh
TLS=off PORT=8099 DATA_DIR=./data node server.js
# open http://localhost:8099 (localhost counts as a secure context)
```
