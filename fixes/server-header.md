# Server header reveals software version

Finding id: `server-header` · Severity: low

**What is wrong:** The Server or X-Powered-By header shows the server software and version.

**What happens if you don't fix it:** The server tells attackers the exact software and version. They look up its known flaws and hit it first.

## What to do

1. Nginx: `server_tokens off;` Apache: `ServerTokens Prod`, `ServerSignature Off`; PHP: `expose_php = Off`.
2. Cloudflare: a Transform Rule or Worker can remove `X-Powered-By` and rewrite `Server`. (Cloudflare's own `server: cloudflare` without a version is not a finding.)

## How to check it is fixed

`node check.mjs <domain> --json` → finding `server-header` is gone.

## Ask the owner first

- Where is the site hosted?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
