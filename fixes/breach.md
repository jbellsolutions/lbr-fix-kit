# Leaked staff logins in public breach lists

Finding id: `breach` · Severity: high

**What is wrong:** Public breach indexes have records tied to the domain.

**What happens if you don't fix it:** The stolen logins are tried against the email, banking and payroll accounts. People reuse passwords, so one leak at a supplier is often the way in.

## What to do

1. Have the owner or the mail admin force a password reset for the affected mailboxes; make sure the new passwords are unique.
2. Turn on app-based MFA (authenticator app, not SMS) for email, banking, payroll and the domain registrar.
3. Check that the leaked passwords are not reused anywhere; a password manager settles it.

## How to check it is fixed

The breach count is a public list (Hudson Rock/HIBP); it clears only when the leak list is updated. Confirm the resets and MFA instead.

## Ask the owner first

- Can someone reset the mailbox passwords today and switch on MFA?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
