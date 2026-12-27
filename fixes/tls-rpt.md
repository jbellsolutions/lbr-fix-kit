# TLS-RPT (mail TLS reporting)

Finding id: `tls-rpt` · Severity: low

**What is wrong:** No TLS-RPT record at `_smtp._tls.<domain>`.

**What happens if you don't fix it:** Nobody tells you when mail to the domain is sent without encryption, so a downgrade can run for months unnoticed.

## What to do

1. Add a TXT record at `_smtp._tls.<domain>` with `v=TLSRPTv1; rua=mailto:tlsrpt@<domain>` (a mailbox on the domain, or an address the owner reads).
2. Google Workspace Admin → Apps → Gmail → Compliance can generate the same record.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `tls-rpt` is gone.

## Ask the owner first

- Which mailbox can receive the TLS reports?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
