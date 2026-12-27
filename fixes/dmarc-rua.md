# DMARC reporting address (rua)

Finding id: `dmarc-rua` · Severity: low

**What is wrong:** The DMARC record has no `rua=` address, so nobody sees reports of who is sending mail as the domain.

**What happens if you don't fix it:** You will not see who is sending email as you, or which of your own tools are failing. Spoofed mail is blocked quietly at best; you find out when a customer asks about an invoice you never sent.

## What to do

1. Find the existing `_dmarc` TXT record in the DNS dashboard.
2. Add `rua=mailto:dmarc@<domain>` (semicolon-separated). Example: `v=DMARC1; p=reject; rua=mailto:dmarc@<domain>`.
3. If the domain has no mailbox, use an address that exists (a Google or Microsoft mailbox on the same domain).

## How to check it is fixed

`node check.mjs <domain> --json` → finding `dmarc-rua` is gone.

## Ask the owner first

- Which mailbox can receive the DMARC reports?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
