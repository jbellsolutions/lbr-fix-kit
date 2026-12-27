# Clickjacking protection (X-Frame-Options)

Finding id: `x-frame-options` · Severity: medium

**What is wrong:** No `X-Frame-Options` header and no `frame-ancestors` in a CSP.

**What happens if you don't fix it:** Anyone can put the site in an invisible frame over a fake page. The visitor thinks they are clicking the real button and is really clicking theirs (clickjacking).

## What to do

1. Add the response header `X-Frame-Options: SAMEORIGIN` (best: also `frame-ancestors 'self'` in the CSP).
2. Cloudflare: Rules → Transform Rules → Modify Response Header → Set static header X-Frame-Options = SAMEORIGIN.
3. Apache: `Header always set X-Frame-Options "SAMEORIGIN"`; Nginx: `add_header X-Frame-Options "SAMEORIGIN" always;`.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `x-frame-options` is gone.

## Ask the owner first

- Where is the site hosted / is it behind Cloudflare?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
