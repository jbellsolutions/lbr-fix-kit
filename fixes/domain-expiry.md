# Domain registration expiry

Finding id: `domain-expiry` · Severity: high

**What is wrong:** The domain registration is expiring soon (or has expired).

**What happens if you don't fix it:** If the registration lapses, anyone can buy the domain in the hours before it comes back, and take the email, website and customer trust with it.

## What to do

1. Log in at the registrar and renew the domain (add several years).
2. Turn on auto-renew and registrar lock (transfer lock); confirm the registrar contact email is one the owner reads.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `domain-expiry` is gone.

## Ask the owner first

- Where is the domain registered, and who controls the registrar login?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
