# HSTS header

Finding id: `hsts` · Severity: medium

**What is wrong:** No `Strict-Transport-Security` response header.

**What happens if you don't fix it:** A visitor on hostile Wi-Fi can be silently downgraded from https to http on the first request, and their session can be captured.

## What to do

1. Add the response header `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
2. Cloudflare: SSL/TLS → Edge Certificates → HSTS → Enable, max-age 12 months, include subdomains (do not enable preload unless the owner wants it permanent).
3. Other hosts: Apache `Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"`; Nginx `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`.
4. Managed site builders (Squarespace, Wix): if they do not allow custom headers, note it for their host support.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `hsts` is gone.

## Ask the owner first

- Where is the website hosted (or is it behind Cloudflare)?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
