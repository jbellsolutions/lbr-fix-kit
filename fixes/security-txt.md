# security.txt (how to report a problem)

Finding id: `security-txt` · Severity: low

**What is wrong:** No `https://<domain>/.well-known/security.txt` with a Contact line.

**What happens if you don't fix it:** Someone who finds a problem has no safe way to tell you. They may give up, post it, or sell it.

## What to do

1. Create the file `/.well-known/security.txt` on the website with: `Contact: mailto:security@<domain>` (or the owner's email), `Expires: <date 1 year from now>`, `Preferred-Languages: en`, `Canonical: https://<domain>/.well-known/security.txt`.
2. Cloudflare or the host: put a static file at that path (Cloudflare Pages/Worker or the host's file manager).

## How to check it is fixed

`node check.mjs <domain> --json` → finding `security-txt` is gone.

## Ask the owner first

- Which email should receive security reports?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
