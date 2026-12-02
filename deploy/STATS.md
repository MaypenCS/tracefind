# Traffic stats page (v1.4)

A private page at **https://tracefind.maypencs.net/stats** showing how the public site is used.

## Turn it on

In `/etc/tracefind/tracefind.env` add:

```
TRACEFIND_STATS_DB=/var/lib/tracefind/stats.db
TRACEFIND_STATS_PASSWORD=<long random password>
```

Make a password with `python3 -c "import secrets; print(secrets.token_urlsafe(18))"`, then
`sudo systemctl restart tracefind`. Open `/stats`, type any username and that password.
With no password set, `/stats` returns "Not found".

## What it shows

- Visitors and **email searches** for the last 24 hours, 7 days and 30 days
- Codes emailed, emails verified, breached vs clean, domain scans, password checks, report downloads
- A table of the last 14 days
- **Countries**, from Cloudflare's `CF-IPCountry` header (needs `TRACEFIND_TRUST_CLOUDFLARE=1`; XX = unknown, T1 = Tor)
- **Traffic sources**: `utm_source` if the link was tagged, otherwise the referrer (facebook, google, ...).
  Tag ad links like `https://tracefind.maypencs.net/?utm_source=facebook`.

An *email search* counts when breach results are actually shown, i.e. after the inbox is verified.
Visitors are counted once per browser tab session.

## Privacy

Only anonymous counts are stored: time, event type, source label, country code and breached/clean.
No IPs, emails or domains. Counts older than 400 days are deleted automatically.
