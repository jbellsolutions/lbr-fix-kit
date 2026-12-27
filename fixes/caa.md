# CAA record (who may issue certificates)

Finding id: `caa` · Severity: low

**What is wrong:** No CAA record: any certificate authority may issue a certificate for the domain.

**What happens if you don't fix it:** Any certificate authority may issue a certificate for the domain by mistake or by fraud. A fake padlock looks the same to visitors.

## What to do

1. Find out which CA issues the site certificate (often Let's Encrypt or Google Trust Services via Cloudflare).
2. Add CAA records at the domain root: `0 issue "letsencrypt.org"` and/or `0 issue "pki.goog"` (Cloudflare uses both) — also `0 iodef "mailto:security@<domain>"` so CAs can report a request.
3. Only add the CAs the site actually uses; a wrong CAA blocks certificate renewal.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `caa` is gone.

## Ask the owner first

- Who issues the site certificate (Cloudflare, your host, Let's Encrypt)?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
