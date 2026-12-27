# WordPress login page exposed

Finding id: `wp-login` · Severity: high

**What is wrong:** `/wp-login.php` answers publicly and a WordPress site was detected.

**What happens if you don't fix it:** Bots hit the WordPress login around the clock with leaked passwords from other breaches. One reused staff password is enough to take over the site.

## What to do

1. Put the login behind Cloudflare Access or a WAF rule (Cloudflare: Security → WAF → Custom rules → block /wp-login.php except the owner's IP or country), or use a login-limit plugin.
2. Turn on two-factor auth for every WordPress admin (a 2FA plugin or the host's).
3. Make sure WordPress core, themes and plugins are updated and old admins are removed.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `wp-login` is gone (login no longer reachable publicly).

## Ask the owner first

- Who maintains the WordPress site? Is there a 2FA plugin and an admin list?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
