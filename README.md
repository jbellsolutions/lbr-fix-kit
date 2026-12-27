# Let's Be Real Cyber · Fix Kit

A guided, self-install walkthrough for the security gaps found on your website. Your own Claude Code
or Codex does the work with you: it checks your domain, explains each gap, asks before changing
anything, and proves the fix afterwards.

## Start it

**Claude Code** (in a terminal):

```
git clone https://github.com/jbellsolutions/lbr-fix-kit && cd lbr-fix-kit && claude
```

Then type: `Fix my domain: yourbusiness.com`

**Codex** (in a terminal):

```
git clone https://github.com/jbellsolutions/lbr-fix-kit && cd lbr-fix-kit && codex
```

Then type: `Fix my domain: yourbusiness.com`

No coding tool? Open `CLAUDE.md` and paste it plus `Fix my domain: yourbusiness.com` into any AI
assistant that can run commands; or forward this repo to your IT or web person.

## What it does

1. Runs `node check.mjs yourbusiness.com` (plain Node 18+, nothing to install) to see the gaps.
2. Goes through them high → medium → low, one at a time, reading `fixes/<id>.md`.
3. Asks the one or two questions it needs (who hosts your DNS, who sends your mail).
4. Tells you what it is about to change, and waits for your yes before every change — or gives you the
   exact record to paste into your provider dashboard.
5. Re-checks and shows you before and after.

## What it will not do

- No passwords, no API keys, no logins handed over.
- Only your own domain. No other websites, people or companies.
- Passive checks only: DNS, your public pages, your certificate, the registry. No port scans, no
  attacks, no tests behind your firewall.
- Nothing is stored: the check runs on your own computer.

## What is inside

- `check.mjs` — the passive checker (same checks as the 1-page report).
- `CLAUDE.md` / `AGENTS.md` — the guided walkthrough (Claude Code and Codex read these).
- `fixes/<id>.md` — one page per finding: what is wrong, what happens if you don't fix it, exact steps
  for the common providers, how to verify, and what to ask you first.

_From Let's Be Real Cyber · letsberealcyber.com_
