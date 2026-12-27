# Risky open ports in the public index

Finding id: `ports` · Severity: medium

**What is wrong:** Public index (Shodan InternetDB) lists remote-access ports open on the business's own IP.

**What happens if you don't fix it:** Public indexes list the risky ports open on the IP. Automated scans pick it up within hours and try the default password or the known flaw of that device.

## What to do

1. Confirm the listed hostnames really belong to the owner (if the IP is a CDN or shared host, the ports belong to the host — no action).
2. Find the device: remote desktop (3389), SSH (22), database (3306/5432/1433), NAS, VPN or a camera DVR.
3. Turn off the port forward on the router, or put the device behind the VPN/Cloudflare Tunnel/Access instead of exposing it.
4. Update the device firmware and change its default password.

## How to check it is fixed

`node check.mjs <domain> --json` → finding `ports` is gone after the public index refreshes (hours to days).

## Ask the owner first

- What device is that port for (remote desktop, NAS, camera, database)?

Rules: ask before every change; never ask for a password; only touch this owner's own domain.
