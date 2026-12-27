# DMARC record (email spoofing lock)

Finding id: `dmarc` · Severity: high

**What is wrong:** There is no DMARC record at `_dmarc.<domain>`, so inboxes have no instruction to block forged mail using the domain.

**What happens if you don't fix it:** Anyone can send email that looks exactly like it came from the domain. They use it to invoice customers, ask the bookkeeper to change bank details, or tell staff to "confirm" a password.

## What to do

1. Ask the owner who handles their DNS (Cloudflare, GoDaddy, Namecheap, Google Domains, Squarespace, their web host). Work in that dashboard.
2. Find out which service sends their mail (Google Workspace, Microsoft 365, Cloudflare Email Routing, Zoho, a host IMAP, none). If none sends from this domain, a DMARC record is still worth having so nobody can spoof it.
3. Add a TXT record: name `_dmarc`, value `v=DMARC1; p=none; rua=mailto:dmarc@<domain>; fo=1` (monitor for 1–2 weeks; then change `p=none` to `p=quarantine` and later `p=reject`).
4. If a DMARC record already exists as `p=none`, this fix is to move it to `p=quarantine` once the owner confirms their mail works. Otherwise leave the policy and add the rua (see dmarc-rua).
5. Cloudflare: DNS → Records → Add record → Type TXT, Name `_dmarc`, Content as above → Save.
6. GoDaddy: DNS → DNS Records → Add → Type TXT, Name `_dmarc`, Value as above → Save. Namecheap: Advanced DNS → Add New Record → TXT.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `dmarc` is gone (state `pass`). TXT at `_dmarc.<domain>` starts with `v=DMARC1`.

## Ask the owner first

- Who hosts your DNS?
- Who sends your email (Google Workspace, Microsoft 365, your host, Cloudflare Email Routing)?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
