# Putting TraceFind online at tracefind.maypencs.net

This runs the **public version** of TraceFind on your spare Linux laptop:
- username sweep turned off
- history shown only to people who prove they own the email or domain
- rate limits on every search
- scans deleted after 90 days

The laptop never opens a port on your router. **Cloudflare Tunnel** makes an outgoing connection
to Cloudflare, and visitors reach TraceFind through Cloudflare, so your home IP address stays hidden.

```
visitor → Cloudflare (HTTPS) → tunnel → laptop 127.0.0.1:8000 → TraceFind
```

Commands assume Debian or Ubuntu (or Mint). Run them as your normal user with `sudo`.

---

## 0. Prepare the laptop

- **Network:** put the laptop on your router's **guest network**, or any network that can't reach the
  family media server. If TraceFind were ever compromised, it then can't touch anything else at home.
- **Updates on autopilot:**
  ```bash
  sudo apt update && sudo apt full-upgrade -y
  sudo apt install -y unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades
  ```
- **Firewall:** nothing needs to come in, because the tunnel connects outward.
  ```bash
  sudo apt install -y ufw && sudo ufw default deny incoming && sudo ufw default allow outgoing && sudo ufw enable
  ```
- **Keep it awake with the lid closed:** in `/etc/systemd/logind.conf` set `HandleLidSwitch=ignore` and
  `HandleLidSwitchExternalPower=ignore`, then `sudo systemctl restart systemd-logind`. Also turn off
  automatic sleep in the power settings, and keep it plugged in.

## 1. Install TraceFind

```bash
sudo apt install -y python3 python3-venv git
sudo useradd --system --home /opt/tracefind --shell /usr/sbin/nologin tracefind
sudo git clone https://github.com/MaypenCS/tracefind.git /opt/tracefind
cd /opt/tracefind/backend
sudo python3 -m venv .venv
sudo .venv/bin/pip install -r requirements.txt
sudo chown -R root:root /opt/tracefind        # code is read-only to the service
```
(If you haven't pushed v1.2 to GitHub yet, push from your PC first, or copy the project folder over.)

Run the tests once: `sudo .venv/bin/pip install pytest && sudo .venv/bin/python -m pytest -q`
(the 100 tests need no network).

## 2. Settings

```bash
sudo mkdir -p /etc/tracefind
sudo cp /opt/tracefind/deploy/tracefind.env.example /etc/tracefind/tracefind.env
sudo chmod 600 /etc/tracefind/tracefind.env
python3 -c "import secrets; print(secrets.token_hex(32))"   # copy this
sudo nano /etc/tracefind/tracefind.env
```
Fill in `TRACEFIND_SECRET` (the value you just printed) and `SMTP_PASSWORD`. Everything else is
already set for maypencs.net.

## 3. Start the service

```bash
sudo cp /opt/tracefind/deploy/tracefind.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tracefind
systemctl status tracefind                      # should say "active (running)"
curl -s http://127.0.0.1:8000/api/config        # should include "public": true
journalctl -u tracefind -f                      # live logs (Ctrl+C to exit)
```

## 4. Move maypencs.net's DNS to Cloudflare (free plan)

Tunnels with your own hostname need the domain's DNS at Cloudflare. **Email and the landing page
keep working**, as long as every record is copied over first.

1. Create a free account at cloudflare.com and **Add a domain**: `maypencs.net`.
2. Cloudflare scans your current IONOS records. **Before continuing, open IONOS → Domains →
   maypencs.net → DNS side by side, and check that every record is in Cloudflare:**
   - the website records (`@` and `www` A/AAAA pointing at IONOS webspace)
   - **MX** records (IONOS mail servers)
   - the **SPF** TXT record (`v=spf1 include:_spf-us.ionos.com ~all`)
   - **DKIM** records (`s1-ionos._domainkey`, `s2-ionos._domainkey`)
   - `_dmarc` TXT, plus any `_tracefind` TXT ownership record
   - **Mail records must be "DNS only" (grey cloud)**, never proxied.
3. Remove the old IONOS forwarding on `tracefind.maypencs.net`; the tunnel replaces it.
4. In IONOS, change maypencs.net's **name servers** to the two Cloudflare gives you.
   It can take a few hours. Cloudflare emails you when the domain is active.
5. Afterwards: send yourself an email, check maypencs.net loads, and run TraceFind's Domain tab
   on maypencs.net. SPF, DKIM and MX should still be green.

## 5. Create the tunnel

In Cloudflare: **Zero Trust → Networks → Tunnels → Create a tunnel** (type *Cloudflared*), name it
`tracefind`. Choose Debian/Ubuntu, and Cloudflare shows install commands with your token. Run them
on the laptop. They install `cloudflared` as a service that starts on boot.

Then add a **Public hostname**:

| Field | Value |
|---|---|
| Subdomain | `tracefind` |
| Domain | `maypencs.net` |
| Service type | `HTTP` |
| URL | `127.0.0.1:8000` |

Save, then open **https://tracefind.maypencs.net** 🎉

## 6. Check it's locked down

- There's **no Username tab**, and History asks for *your* email or domain.
- `https://tracefind.maypencs.net/docs` gives "Not found".
- Do 11 breach checks in a row: the 11th says "Too many requests".
- Send yourself a verification code. It should arrive from admin@maypencs.net.
- Scan `tracefind.maypencs.net` in the Domain tab. HTTPS and security headers should pass.

## Updating later

Back up first. If the backup fails, stop here.

```bash
cd /opt/tracefind
sudo bash scripts/backup.sh                     # prints the path of each copy
sudo git status --short                         # must print nothing; if not, stop and check why
sudo git rev-parse HEAD | sudo tee /var/backups/tracefind/previous-commit
sudo backend/.venv/bin/pip freeze | sudo tee /var/backups/tracefind/previous-packages.txt
sudo git pull --ff-only origin main
sudo backend/.venv/bin/pip install -r backend/requirements.txt
sudo systemctl restart tracefind
```

**First time only:** an install that doesn't have `scripts/backup.sh` yet can run GitHub's copy
without changing the checkout:

```bash
cd /opt/tracefind && sudo git fetch origin
sudo git show origin/main:scripts/backup.sh | sudo bash -s
```

Then check it:

```bash
systemctl is-active tracefind                                   # active
curl -fsS http://127.0.0.1:8000/api/config; echo                # should include "public": true
curl -fsS https://tracefind.maypencs.net/api/health; echo
journalctl -u tracefind -n 50 --no-pager                        # no tracebacks since the restart
```

## Backups and rolling back

`scripts/backup.sh [DATA_DIR] [BACKUP_DIR]` is safe to run while the site is up. It copies
`history.db` and `stats.db` from `/var/lib/tracefind` to `/var/backups/tracefind`, with the UTC time
in the file names, and runs an integrity check on each copy. A non-zero exit means no usable backup
was made. It leaves out `verify.db` (short-lived sign-in codes that the app recreates) and never
reads `/etc/tracefind/tracefind.env`, so keep `TRACEFIND_SECRET` and the mail password in the
password manager.

**Roll back the code** to the commit saved before the update:

```bash
cd /opt/tracefind
PREV=$(sudo cat /var/backups/tracefind/previous-commit)
sudo git checkout --detach "$PREV"
sudo backend/.venv/bin/pip install -r /var/backups/tracefind/previous-packages.txt
sudo systemctl restart tracefind
```

Run the same checks as after an update. The next update starts with `sudo git checkout main`.

**Restore the data** only if it's damaged. It drops every scan saved since the backup, and brings
back scans that visitors deleted after it was made. Keep the damaged file until the site is checked:

```bash
sudo systemctl stop tracefind
sudo mv /var/lib/tracefind/history.db /var/lib/tracefind/history.db.damaged
sudo rm -f /var/lib/tracefind/history.db-journal         # belongs to the damaged file
sudo install -o tracefind -g tracefind -m 600 \
  /var/backups/tracefind/history_<timestamp>.db /var/lib/tracefind/history.db
sudo systemctl start tracefind
```

`stats.db` is restored the same way, with its own name.

**Old copies hold visitors' emails and results**, and the script never deletes them. Remove the ones
you no longer need, so they don't outlive the site's own retention (`TRACEFIND_HISTORY_DAYS`). This
lists copies older than 30 days; add `-delete` at the end once the list looks right:

```bash
sudo find /var/backups/tracefind -name '*.db' -mtime +30 -print
```

**Romaine to confirm on the server:**
- the paths above match the live install, and `/var/backups` has enough free space
- how long to keep copies, and whether one should also be stored off the server

## Good to know

- **Package versions are pinned.** `backend/constraints.txt` holds the exact versions CI tested, and
  `backend/requirements.txt` points to it, so the normal install command also applies package updates.
  `previous-packages.txt` records what was installed before the update, so a rollback restores those
  versions too. The weekly `dependency-audit` workflow goes red if a pinned version has a known
  vulnerability.
- **Free breach source limits:** XposedOrNot's free tier allows about 100 lookups a day from one IP,
  and every visitor shares the laptop's IP. When that runs out, visitors see a "try again later"
  message. XposedOrNot's free API is meant for personal, low-volume use, so for real traffic, add an
  `HIBP_API_KEY` or move to XposedOrNot's paid plan.
- **Privacy:** visitors' emails and results are stored for 90 days. Add a short privacy notice
  (what's stored, for how long, and how to ask for deletion) before you promote the site.
- **If the laptop is off, the site is down.** Cloudflare shows an error page. When traffic grows,
  the same setup moves to a small cloud server: just install `cloudflared` there.
