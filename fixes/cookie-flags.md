# Session cookie flags (Secure, HttpOnly, SameSite)

Finding id: `cookie-flags` · Severity: medium

**What is wrong:** cookies set by the site are missing Secure, HttpOnly or SameSite.
**What happens if you don't fix it:** a stolen session cookie is a key that skips the password and MFA. A malicious browser extension, one injected script or someone on the network can lift a cookie that is not locked down, and they are logged in as your user.

## What to do

1. Find where the site sets cookies: the app code, the login plugin (WordPress: security plugin or `functions.php`), or the host/CDN. In the browser: DevTools → Application → Cookies shows each cookie's flags.
2. Set every session cookie with `Secure; HttpOnly; SameSite=Lax` (use `SameSite=None; Secure` only where a third-party embed needs it).
3. On Cloudflare, a Worker can rewrite the `Set-Cookie` response header while the app is being fixed; on WordPress, the security plugin (e.g. Wordfence/Hide My WP) or a small snippet in `functions.php` can add the flags.
4. Reload the homepage and log in; confirm the flags in DevTools.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `cookie-flags` is gone (or pass/info).

## Ask the owner first

- Is there a login or member area on the site, or is it a static/landing page? (No login = usually no session cookie to fix.)
