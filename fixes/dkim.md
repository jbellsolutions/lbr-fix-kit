# DKIM signing key

Finding id: `dkim` · Severity: medium

**What is wrong:** No DKIM public key was found at the common selectors (`default`, `google`, `selector1`, `selector2`, `k1`, …).

**What happens if you don't fix it:** Mail that claims to be from the domain arrives without a verifiable signature, so receivers cannot tell real mail from forged mail and legitimate mail is more likely to land in spam.

## What to do

1. Ask: does the domain actually send email? If it only receives and forwards (e.g. Cloudflare Email Routing only), DKIM is optional — note that and skip.
2. Google Workspace: Admin console → Apps → Google Workspace → Gmail → Authenticate email → Generate new record → add the TXT record at `google._domainkey` in DNS → turn on.
3. Microsoft 365: Microsoft 365 Defender → Email authentication → DKIM → select the domain → enable → copy the two CNAME records (`selector1._domainkey`, `selector2._domainkey`) into DNS.
4. Other hosts/providers: the mail provider gives the DKIM record; add the TXT/CNAME exactly as given.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `dkim` is gone (key found at one of the common selectors).

## Ask the owner first

- Do you send email from this domain, and through which service?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
