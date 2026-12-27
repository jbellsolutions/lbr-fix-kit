# Referrer-Policy header

Finding id: `referrer-policy` · Severity: low

**What is wrong:** No `Referrer-Policy` header.

**What happens if you don't fix it:** Full page addresses, including reset or login tokens in links, leak to every other site visitors visit.

## What to do

1. Add the response header `Referrer-Policy: strict-origin-when-cross-origin`.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `referrer-policy` is gone.

## Ask the owner first

- No questions needed — confirm before changing anything.

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
