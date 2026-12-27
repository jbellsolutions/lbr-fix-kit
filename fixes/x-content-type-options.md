# X-Content-Type-Options header

Finding id: `x-content-type-options` · Severity: low

**What is wrong:** No `X-Content-Type-Options` header.

**What happens if you don't fix it:** Browsers may guess the type of a file and run a script that was meant as data.

## What to do

1. Add the response header `X-Content-Type-Options: nosniff` (Cloudflare Transform Rule, Apache Header, or Nginx add_header).

## How to check it is fixed

`node check.mjs <domain> --json` → finding `x-content-type-options` is gone.

## Ask the owner first

- No questions needed — confirm before changing anything.

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
