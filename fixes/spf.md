# SPF record (who may send mail for the domain)

Finding id: `spf` · Severity: high

**What is wrong:** No SPF record exists, or it ends in `~all` (soft) which tells receivers to accept suspicious senders.

**What happens if you don't fix it:** Mail servers have no list of who may send mail for the domain. A criminal can send messages as staff from their own server and many inboxes will accept them.

## What to do

1. Ask which services send mail as the domain. Typical SPF includes: Google Workspace `include:_spf.google.com`, Microsoft 365 `include:spf.protection.outlook.com`, Cloudflare Email Routing `include:_spf.mx.cloudflare.net`, Zoho `include:zoho.com`, Shopify `include:shops.shopify.com`, Squarespace `include:_spf.squarespace.com`.
2. Edit the TXT record at the root `<domain>`: `v=spf1 include:... -all` (keep every real sender; end in `-all` once all are listed).
3. If there are more than 10 `include` entries, the SPF lookup limit is hit: ask the mail provider which ones can be removed.
4. If CF Email Routing is the only mail system and it only forwards (no sending), `v=spf1 include:_spf.mx.cloudflare.net ~all` is what Cloudflare recommends; changing to `-all` is safe once no other sender exists.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `spf` is gone (`-all`, 10 lookups or fewer).

## Ask the owner first

- Which services send email as your domain?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
