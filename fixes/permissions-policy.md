# Permissions-Policy header

Finding id: `permissions-policy` · Severity: low

**What is wrong:** No `Permissions-Policy` header.

**What happens if you don't fix it:** Embedded content is not limited: camera, microphone, location and other browser features may be requested from any frame on the page.

## What to do

1. Add the response header `Permissions-Policy: camera=(), microphone=(), geolocation=()` (allow any one the site really needs, e.g. `microphone=(self)`).

## How to check it is fixed

`node check.mjs <domain> --json` → finding `permissions-policy` is gone.

## Ask the owner first

- Does the site use the camera, microphone or location (e.g. a chat widget)?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
