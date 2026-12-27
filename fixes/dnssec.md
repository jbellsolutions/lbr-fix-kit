# DNSSEC

Finding id: `dnssec` · Severity: low

**What is wrong:** No DS record in the parent zone: DNSSEC is not enabled.

**What happens if you don't fix it:** Someone on the network path can fake the DNS answer and send visitors to a look-alike site, or send mail to their server.

## What to do

1. At the DNS provider: enable DNSSEC. Cloudflare: DNS → Settings → DNSSEC → Enable; it shows the DS record.
2. Copy that DS record to the registrar (GoDaddy, Namecheap, Squarespace, etc.) under DNSSEC / DS records.
3. Wait up to a day for it to become active; `node check.mjs <domain>` shows the DS record once live.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `dnssec` is gone (DS record found).

## Ask the owner first

- Who hosts the DNS, and where is the domain registered?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
