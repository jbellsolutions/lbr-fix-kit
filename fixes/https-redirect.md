# http:// must redirect to https://

Finding id: `https-redirect` · Severity: medium

**What is wrong:** `http://<domain>/` serves the site without redirecting to https.

**What happens if you don't fix it:** Someone who types the domain gets the unencrypted page first; on public Wi-Fi that page or its form can be altered before they reach https.

## What to do

1. Cloudflare: SSL/TLS → Edge Certificates → turn Always Use HTTPS ON (and add a Redirect Rule http→https if the site lives elsewhere).
2. cPanel/Apache: in .htaccess add `RewriteEngine On`, `RewriteCond %{HTTPS} off`, `RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]`.
3. Nginx: `server { listen 80; server_name <domain>; return 301 https://$host$request_uri; }`.
4. Squarespace/Wix/Shopify hosts: usually automatic once https is on; if not, ask the host support to force https.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `https-redirect` is gone (http returns a 3xx to https).

## Ask the owner first

- Where is the website hosted?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
