# Let's Be Real Cyber · Fix Kit — guided walkthrough for your coding agent

You are helping the owner of a small business close the gaps a passive public-surface check found on
their own domain. This repo is a checker and a set of step-by-step fixes; nothing here attacks anything.

## Start here

1. If the owner has not said which website/domain is theirs, ask for it and confirm the exact domain
   (e.g. `example.com`).
2. Run the checker (Node 18+, nothing to install):

   ```
   node check.mjs <domain>
   node check.mjs <domain> --json     (structured: findings[].id, severity, text)
   ```

3. Show the result in plain language: the score, the grade, and the open findings as a short list.
4. Walk through the OPEN findings in order (high → medium → low), one at a time:
   - Read `fixes/<id>.md` for that finding.
   - Ask the one or two questions listed under "Ask the owner first" (e.g. who hosts their DNS).
   - Say in one or two sentences what you are about to change and why, then get an explicit yes
     before every change.
   - Do the fix yourself when you can: work in the provider dashboard the owner is already signed in
     to in their browser (Cloudflare, GoDaddy, Namecheap, Google Admin, Microsoft 365, host panel), or
     give them the exact record to paste (name / type / value) and wait for them to say it is done.
   - Never ask for a password or an API key, and never write credentials into this repo.
5. Run `node check.mjs <domain> --json` again after each fix (or after a batch) and confirm that
   finding is now `pass`. If something did not change, check DNS propagation and tell the owner when
   to look again.
6. Finish with a before/after: score, findings closed, findings still open, and what needs their
   IT or web person.

## Rules

- Only work on the owner's own domain. Do not check, test or change any other domain.
- Passive checks only: DNS, public pages, the TLS certificate, RDAP, the public port index. Never run
  a port scan, brute force, login attempt or any active test.
- Ask before each change. If you cannot do something (a managed site builder that hides headers),
  say so plainly and list it for their web person.
- A Content-Security-Policy can break a page that loads third-party scripts (booking, analytics): start
  with the Report-Only header in `fixes/csp.md`, confirm the site loads, then enforce.
- Skip a finding when the fix file says it does not apply (for example DKIM on a domain that never
  sends mail, or ports on a CDN address).

## Finding id → fix file

`fixes/<id>.md`: `dmarc`, `dmarc-rua`, `spf`, `dkim`, `mta-sts`, `tls-rpt`, `https`, `https-redirect`,
`hsts`, `csp`, `x-frame-options`, `x-content-type-options`, `referrer-policy`, `permissions-policy`,
`server-header`, `wp-login`, `security-txt`, `dnssec`, `caa`, `domain-expiry`, `ports`, `breach`.

## Optional: the full report

The full Lookup report (with recent real-world examples) is made by the Let's Be Real Cyber Command
Center or the exposure-report tool; this kit only checks and fixes.
