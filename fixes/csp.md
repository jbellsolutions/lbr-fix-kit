# Content-Security-Policy header

Finding id: `csp` · Severity: medium

**What is wrong:** No `Content-Security-Policy` response header.

**What happens if you don't fix it:** One injected script (a bad plugin, a hijacked ad, a widget) can run on every page of the site, send visitor data out, or show a fake login.

## What to do

1. Start safe: publish `Content-Security-Policy-Report-Only: default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'` for a day and watch the console for blocked items.
2. Then enforce: same value as `Content-Security-Policy`. Remove `'unsafe-inline'` from script-src if the site allows; add the hosts the site really uses (analytics, booking, fonts).
3. Cloudflare: Rules → Transform Rules → Modify Response Header → Set static header `Content-Security-Policy` (or use a Worker).
4. Apache/Nginx: add_header Content-Security-Policy "...". Tell the owner a wrong CSP can block parts of the page; check the site loads after enforcing.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `csp` is gone.

## Ask the owner first

- Is it OK to add a security header that may need small changes if the site uses third-party scripts (booking, analytics)?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
