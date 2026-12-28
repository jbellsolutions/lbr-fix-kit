# Lookalike domains registered

Finding id: `lookalike` · Severity: medium

**What is wrong:** domains that look almost like the real one are registered (typo, hyphen, other TLD, "login"/"secure" prefix or suffix).
**What happens if you don't fix it:** a criminal registers a domain that looks almost like yours, sends email from it asking staff or customers to "log in" or "confirm an invoice", and harvests passwords.

## What to do

1. List the registered lookalikes from the finding (and look them up: WHOIS/RDAP, what the page shows).
2. For each one:
   - parked / for sale / squatter → report to the registrar or host abuse contact, or buy it if cheap;
   - shows a copy of your site or a login page → report to the registrar/host abuse, and to Google Safe Browsing; warn staff and customers;
   - a real business with a similar name → note it, no action.
3. Tell staff and customers the only real domain is the owner's domain, and that email should be checked by the sender address (not the display name).
4. Optional: add the convincing lookalikes to a block list (Cloudflare, mail gateway) and monitor them.

## How to check it is fixed

Re-run `node check.mjs <domain> --json` after the lookalikes are taken down or bought (the list is re-checked live).

## Ask the owner first

- Has anyone reported strange emails or a fake site recently?
