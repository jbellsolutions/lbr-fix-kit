# MTA-STS (mail transport policy)

Finding id: `mta-sts` · Severity: low

**What is wrong:** No MTA-STS policy published (TXT `_mta-sts` plus the policy file on `mta-sts.<domain>` in enforce mode).

**What happens if you don't fix it:** An attacker on the network route between mail servers can quietly downgrade mail to unencrypted and read or change invoices and attachments on the way.

## What to do

1. Ask who handles mail (and whether the domain receives mail at all; skip when it does not).
2. Find the MX hostname (e.g. `route1.mx.cloudflare.net` or `aspmx.l.google.com`).
3. Add TXT record name `_mta-sts` value `v=STSv1; id=20261227` (any id, change it when the policy changes).
4. Publish the policy file at `https://mta-sts.<domain>/.well-known/mta-sts.txt`: `version: STSv1`, `mode: enforce`, `mx: <mx host>`, `max_age: 86400`. Google Workspace Admin and some hosts generate both for you.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `mta-sts` is gone (TXT found and the policy file says `mode: enforce`).

## Ask the owner first

- Who handles your mail? Does the domain receive mail?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
