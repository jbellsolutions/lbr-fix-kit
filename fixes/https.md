# HTTPS certificate (site must load over https)

Finding id: `https` · Severity: high

**What is wrong:** `https://<domain>/` does not answer (no working certificate), so the site is only reachable over http or shows a browser warning.

**What happens if you don't fix it:** Visitors get a full-page browser warning before they reach the site, and anything they type (forms, logins) travels unencrypted and can be read or changed on the network.

## What to do

1. Ask who hosts the website (Cloudflare, Squarespace, Wix, GoDaddy, WordPress host, their own server).
2. Cloudflare: SSL/TLS → Edge Certificates → check the certificate is active; SSL/TLS mode should be Full (strict) and Always Use HTTPS ON.
3. Shared host / cPanel: turn on the free Let's Encrypt (AutoSSL) certificate; make sure the domain's DNS points at the host.
4. If the DNS has no A record for the apex, add it (or a CNAME to the host) so `https://<domain>` resolves the same as `www`.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `https` is gone (certificate valid, days left above 0).

## Ask the owner first

- Who hosts your website?
- Does the site work if you type https:// before the domain?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
