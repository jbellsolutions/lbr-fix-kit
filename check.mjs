#!/usr/bin/env node
// Let's Be Real Cyber · Fix Kit checker
// Passive public-surface check for one domain. No dependencies. Node 18+.
//
//   node check.mjs yourdomain.com          human summary
//   node check.mjs yourdomain.com --json   full JSON (same finding ids as fixes/<id>.md)
//
// What it looks at: DNS records (over DNS-over-HTTPS), public web pages (GET/HEAD only),
// the TLS certificate, the domain registry (RDAP), the public Shodan index. Nothing logs in,
// nothing is attacked or probed beyond a normal browser visit.

const domain = (process.argv[2] || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].replace(/^www\./, '');
const asJson = process.argv.includes('--json');
if (!domain || !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(domain)) {
  console.error('Usage: node check.mjs <domain> [--json]');
  process.exit(2);
}

const UA = 'LetsBeRealCyberFixKit/1.0 (public-surface check)';

async function doh(name, type) {
  for (const base of ['https://cloudflare-dns.com/dns-query', 'https://dns.google/resolve']) {
    try {
      const r = await fetch(`${base}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`, { headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(8000) });
      if (!r.ok) continue;
      const j = await r.json();
      return (j.Answer || []).map((a) => String(a.data || '').replace(/"/g, '').trim()).filter(Boolean);
    } catch { /* try next */ }
  }
  return [];
}

async function web(url, opts = {}) {
  try {
    const res = await fetch(url, { method: opts.method || 'GET', redirect: 'manual', signal: AbortSignal.timeout(opts.timeout || 9000), headers: { 'User-Agent': UA, Accept: 'text/html,*/*;q=0.8' } });
    let text = '';
    if (opts.read) text = (await res.text().catch(() => '')).slice(0, opts.max || 120000);
    return { ok: true, status: res.status, headers: res.headers, text };
  } catch (e) { return { ok: false, error: String(e.message || e).slice(0, 80) }; }
}

async function tlsCheck() {
  return await new Promise((resolve) => {
    import('node:tls').then(({ default: tls }) => {
      let done = false;
      const sock = tls.connect({ host: domain, port: 443, servername: domain, timeout: 7000, rejectUnauthorized: false }, () => {
        const cert = sock.getPeerCertificate(true);
        if (!done) { done = true; try { sock.end(); } catch { /* */ } resolve({ ok: true, valid_to: cert?.valid_to || null, issuer: cert?.issuer?.O || cert?.issuer?.CN || '' }); }
      });
      sock.on('error', (e) => { if (!done) { done = true; resolve({ ok: false, error: String(e.message || e).slice(0, 80) }); } });
      sock.on('timeout', () => { if (!done) { done = true; try { sock.destroy(); } catch { /* */ } resolve({ ok: false, error: 'timeout' }); } });
    });
  });
}

async function expiry() {
  try {
    const boot = await fetch('https://data.iana.org/rdap/dns.json', { signal: AbortSignal.timeout(8000) }).then((r) => r.json());
    const tld = domain.split('.').pop();
    const svc = boot?.services?.find((s) => (s[0] || []).includes(tld));
    const base = svc?.[1]?.[0];
    if (base) {
      const j = await fetch(`${base}domain/${domain}`, { headers: { Accept: 'application/rdap+json' }, signal: AbortSignal.timeout(8000) }).then((r) => r.json());
      const ev = (j?.events || []).find((e) => /expir/i.test(e.eventAction || ''));
      if (ev?.eventDate) return ev.eventDate;
    }
  } catch { /* unknown */ }
  return null;
}

const [dmarcRecs, txtRecs, mtaStsRecs, tlsRptRecs, bimiRecs, ds, caa, aRecs] = await Promise.all([
  doh(`_dmarc.${domain}`, 'TXT'), doh(domain, 'TXT'), doh(`_mta-sts.${domain}`, 'TXT'),
  doh(`_smtp._tls.${domain}`, 'TXT'), doh(`default._bimi.${domain}`, 'TXT'), doh(domain, 'DS'), doh(domain, 'CAA'), doh(domain, 'A'),
]);
const selectors = ['default', 'google', 'selector1', 'selector2', 'k1', 's1', 's2', 'dkim', 'mail'];
const dkimHits = (await Promise.all(selectors.map(async (sel) => {
  const recs = await doh(`${sel}._domainkey.${domain}`, 'TXT');
  return recs.some((r) => /v=DKIM1|p=[A-Za-z0-9]/.test(r)) ? sel : null;
}))).filter(Boolean);

const [httpsHome, httpHome, secTxt, cert, exp, mtaPolicy, wpLogin, shodan] = await Promise.all([
  web(`https://${domain}/`, { read: true, max: 120000, timeout: 10000 }),
  web(`http://${domain}/`, { timeout: 8000 }),
  web(`https://${domain}/.well-known/security.txt`, { read: true, max: 4000, timeout: 8000 }),
  tlsCheck(),
  expiry(),
  null, null, null,
]);
const mtaTxt = mtaStsRecs.find((t) => /^v=STSv1/i.test(t));
const mtaPolicyRes = mtaTxt ? await web(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, { read: true, max: 4000, timeout: 6000 }) : null;
const cm = /<meta[^>]+name=["']generator["'][^>]+content=["']WordPress/i.test(httpsHome.text || '') || /wp-content\//i.test(httpsHome.text || '');
const wp = cm ? await web(`https://${domain}/wp-login.php`, { read: true, max: 2000, timeout: 8000 }) : { ok: false };
const wpExposed = cm && wp.ok && wp.status === 200 && /user_login|wp-submit|wp-login/i.test(wp.text || '');
let ports = [];
let shodanHosts = [];
let shodanVulns = [];
if (aRecs[0]) {
  try {
    const s = await fetch(`https://internetdb.shodan.io/${aRecs[0]}`, { signal: AbortSignal.timeout(8000) }).then((r) => r.ok ? r.json() : null);
    ports = s?.ports || []; shodanHosts = s?.hostnames || []; shodanVulns = s?.vulns || [];
  } catch { /* none */ }
}
const parent = (h) => { const p = String(h || '').toLowerCase().replace(/\.$/, '').split('.'); return p.slice(-2).join('.'); };
const own = parent(domain);
const orgs = new Set(shodanHosts.map((h) => parent(h)).filter(Boolean));
const ipIsTheirs = shodanHosts.length > 0 && orgs.has(own) && orgs.size <= 2;

const h = {};
if (httpsHome.ok) for (const [k, v] of httpsHome.headers.entries()) h[k.toLowerCase()] = v;
const factors = [];
const add = (id, group, label, state, text, severity) => factors.push({ id, group, label, state, severity: severity || null, text });

// Email protection
const dmarc = dmarcRecs.find((t) => /^v=DMARC1/i.test(t));
if (!dmarc) add('dmarc', 'Email protection', 'DMARC record', 'fail', `No DMARC record. Anyone can send email that looks like it comes from ${domain}.`, 'high');
else {
  const p = /(?:^|;)\s*p\s*=\s*([a-z]+)/i.exec(dmarc)?.[1]?.toLowerCase() || 'none';
  const rua = /(?:^|;)\s*rua\s*=/i.test(dmarc);
  if (p === 'none') add('dmarc', 'Email protection', 'DMARC record', 'fail', 'DMARC is monitor-only (p=none), so forged mail is not blocked.', 'high');
  else add('dmarc', 'Email protection', 'DMARC record', 'pass', `DMARC policy p=${p}${rua ? ' with rua reporting' : ''}.`);
  if (!rua) add('dmarc-rua', 'Email protection', 'DMARC reporting (rua)', 'warn', 'DMARC has no reporting address (rua).', 'low');
}
const spf = txtRecs.find((t) => /^v=spf1/i.test(t));
if (!spf) add('spf', 'Email protection', 'SPF record', 'fail', 'No SPF record: servers are not told who may send mail for the domain.', 'high');
else {
  const all = /(?:^|\s)([~\-+?])all\b/i.exec(spf)?.[1] || '';
  const lookups = (spf.match(/\b(include|a|mx|ptr|exists|redirect)(?=[: ]|$)/gi) || []).length;
  if (all === '-' && lookups <= 10) add('spf', 'Email protection', 'SPF record', 'pass', `SPF ends in -all with ${lookups} lookups.`);
  else if (lookups > 10) add('spf', 'Email protection', 'SPF record', 'warn', `SPF uses ${lookups} DNS lookups (limit is 10).`, 'medium');
  else add('spf', 'Email protection', 'SPF record', 'warn', `SPF ends in ${all || '?'}all (soft). Change to -all once all senders are listed.`, 'medium');
}
if (dkimHits.length) add('dkim', 'Email protection', 'DKIM signing key', 'pass', `DKIM key published (${dkimHits.join(', ')}).`);
else add('dkim', 'Email protection', 'DKIM signing key', 'warn', 'No DKIM key at common selectors. If you send mail from this domain, turn DKIM on at your mail provider.', 'medium');
if (mtaTxt && mtaPolicyRes?.ok && mtaPolicyRes.status === 200 && /mode:\s*enforce/i.test(mtaPolicyRes.text)) add('mta-sts', 'Email protection', 'MTA-STS', 'pass', 'MTA-STS published in enforce mode.');
else add('mta-sts', 'Email protection', 'MTA-STS', 'warn', 'No enforced MTA-STS policy (mail transport can be downgraded).', 'low');
if (tlsRptRecs.some((t) => /^v=TLSRPTv1/i.test(t))) add('tls-rpt', 'Email protection', 'TLS-RPT', 'pass', 'TLS-RPT published.');
else add('tls-rpt', 'Email protection', 'TLS-RPT', 'warn', 'No TLS-RPT record (mail downgrades go unreported).', 'low');

// Website
if (!httpsHome.ok) add('https', 'Website', 'HTTPS certificate', 'fail', `No working HTTPS: https://${domain}/ does not answer.`, 'high');
else {
  const days = cert.valid_to ? Math.round((new Date(cert.valid_to).getTime() - Date.now()) / 864e5) : null;
  if (cert.ok && days !== null && days < 0) add('https', 'Website', 'HTTPS certificate', 'fail', `Certificate expired ${Math.abs(days)} days ago.`, 'high');
  else if (days !== null && days <= 30) add('https', 'Website', 'HTTPS certificate', 'warn', `Certificate expires in ${days} days.`, 'medium');
  else add('https', 'Website', 'HTTPS certificate', 'pass', `Valid certificate${days !== null ? `, ${days} days left` : ''}.`);
}
if (httpHome.ok && httpHome.status >= 300 && httpHome.status < 400) add('https-redirect', 'Website', 'http redirects to https', 'pass', `http:// returns ${httpHome.status}.`);
else if (httpHome.ok) add('https-redirect', 'Website', 'http redirects to https', 'fail', `http://${domain}/ serves without redirecting to https.`, 'medium');
const hdr = (id, label, value, present, sev, bad) => present ? add(id, 'Website', label, 'pass', value || 'Present.') : add(id, 'Website', label, 'fail', bad, sev);
hdr('hsts', 'HSTS header', h['strict-transport-security'], !!h['strict-transport-security'], 'medium', 'No HSTS header.');
hdr('csp', 'Content-Security-Policy', h['content-security-policy'], !!h['content-security-policy'], 'medium', 'No Content-Security-Policy header.');
hdr('x-frame-options', 'X-Frame-Options', h['x-frame-options'], !!h['x-frame-options'] || /frame-ancestors/i.test(h['content-security-policy'] || ''), 'medium', 'Site can be framed by another website.');
hdr('x-content-type-options', 'X-Content-Type-Options', h['x-content-type-options'], !!h['x-content-type-options'], 'low', 'No X-Content-Type-Options header.');
hdr('referrer-policy', 'Referrer-Policy', h['referrer-policy'], !!h['referrer-policy'], 'low', 'No Referrer-Policy header.');
hdr('permissions-policy', 'Permissions-Policy', h['permissions-policy'], !!h['permissions-policy'], 'low', 'No Permissions-Policy header.');
const srv = [h['server'], h['x-powered-by']].filter(Boolean).join(' · ');
if (srv && (/x-powered-by/i.test(srv) || /\d+\.\d+/.test(srv))) add('server-header', 'Website', 'Server header', 'warn', `Server announces the software/version: ${srv}.`, 'low');
else add('server-header', 'Website', 'Server header', 'pass', srv ? `Generic server header (${srv}).` : 'No Server or X-Powered-By header.');
if (wpExposed) add('wp-login', 'Website', 'WordPress login page', 'fail', 'WordPress login page is open to the public (/wp-login.php).', 'high');
else if (cm) add('wp-login', 'Website', 'WordPress login page', 'pass', 'WordPress detected; login not exposed.');
if (secTxt.ok && secTxt.status === 200 && /contact:/i.test(secTxt.text || '')) add('security-txt', 'Website', 'security.txt', 'pass', 'security.txt published.');
else add('security-txt', 'Website', 'security.txt', 'warn', 'No /.well-known/security.txt.', 'low');

// DNS / domain
add('dnssec', 'DNS and domain', 'DNSSEC', ds.length ? 'pass' : 'fail', ds.length ? 'DNSSEC is enabled.' : 'DNSSEC is not enabled.', ds.length ? null : 'low');
add('caa', 'DNS and domain', 'CAA record', caa.length ? 'pass' : 'fail', caa.length ? `CAA set: ${caa.join(' ').slice(0, 90)}` : 'No CAA record.', caa.length ? null : 'low');
if (exp) {
  const days = Math.round((new Date(exp).getTime() - Date.now()) / 864e5);
  if (days < 30) add('domain-expiry', 'DNS and domain', 'Domain registration expiry', 'fail', `Domain expires in ${days} days.`, 'high');
  else if (days < 90) add('domain-expiry', 'DNS and domain', 'Domain registration expiry', 'warn', `Domain expires in ${days} days.`, 'medium');
  else add('domain-expiry', 'DNS and domain', 'Domain registration expiry', 'pass', `Registered until ${exp.slice(0, 10)}.`);
} else add('domain-expiry', 'DNS and domain', 'Domain registration expiry', 'info', 'Expiry date not read (RDAP gave no date).');

// Everyday hacks: cookie flags, lookalike domains
const setCookies = httpsHome.ok && typeof httpsHome.headers.getSetCookie === 'function' ? httpsHome.headers.getSetCookie() : [];
const allCook = setCookies.map((c) => {
  const lower = String(c).toLowerCase();
  return { name: String(c).split('=')[0].trim(), secure: /;\s*secure\b/.test(lower), httpOnly: /;\s*httponly\b/.test(lower), sameSite: (/;\s*samesite=([a-z]+)/i.exec(c) || [])[1] || null };
});
const cook = allCook.filter((c) => !/^__cf/i.test(c.name));
if (!cook.length) add('cookie-flags', 'Everyday hacks', 'Session cookie flags', 'pass', 'No cookies of your own on the homepage.');
else {
  const noSecure = cook.filter((c) => !c.secure).map((c) => c.name);
  const noHttp = cook.filter((c) => !c.httpOnly).map((c) => c.name);
  const weakSite = cook.filter((c) => !c.sameSite || /^none$/i.test(c.sameSite)).map((c) => c.name);
  if (noSecure.length) add('cookie-flags', 'Everyday hacks', 'Session cookie flags', 'fail', `${noSecure.length} of ${cook.length} cookie(s) missing Secure (${noSecure.slice(0, 4).join(', ')}).`, 'medium');
  else if (noHttp.length || weakSite.length) add('cookie-flags', 'Everyday hacks', 'Session cookie flags', 'warn', `${[...new Set([...noHttp, ...weakSite])].slice(0, 4).join(', ')}: missing HttpOnly or SameSite.`, 'low');
  else add('cookie-flags', 'Everyday hacks', 'Session cookie flags', 'pass', `${cook.length} cookie(s), all Secure + HttpOnly + SameSite.`);
}
const sld = domain.split('.')[0]; const tld = domain.split('.').slice(1).join('.');
const lookSet = new Set();
for (const t of ['net', 'org', 'co', 'io', 'us', 'info', 'biz', 'online', 'site', 'shop', 'com']) if (t !== tld) lookSet.add(`${sld}.${t}`);
for (const pre of ['get', 'my', 'the']) lookSet.add(`${pre}${sld}.${tld}`);
for (const suf of ['-online', '-login', '-support', '-secure', '-inc', '-official', '1', 's']) lookSet.add(`${sld}${suf}.${tld}`);
for (let i = 0; i < sld.length; i++) {
  if (sld.length > 3) lookSet.add(sld.slice(0, i) + sld.slice(i + 1) + '.' + tld);
  lookSet.add(sld.slice(0, i) + sld[i] + sld[i] + sld.slice(i + 1) + '.' + tld);
  if (i < sld.length - 1) lookSet.add(sld.slice(0, i) + sld[i + 1] + sld[i] + sld.slice(i + 2) + '.' + tld);
}
lookSet.delete(domain);
const lookList = [...lookSet].slice(0, 48);
const lookHits = (await Promise.all(lookList.map(async (c) => ((await doh(c, 'A')).length ? c : null)))).filter(Boolean);
if (lookHits.length) add('lookalike', 'Everyday hacks', 'Lookalike domains registered', 'fail', `${lookHits.length} lookalike domain(s) resolve to a site: ${lookHits.slice(0, 4).join(', ')}. Find out who owns them.`, 'medium');
else add('lookalike', 'Everyday hacks', 'Lookalike domains registered', 'pass', `None of the ${lookList.length} lookalike domains checked are registered.`);

// Exposure (public index only)
const RISKY = new Set([3389, 5900, 5985, 5986, 22, 23, 21, 445, 139, 1433, 1521, 3306, 5432, 6379, 27017, 9200, 2375, 2376, 10250]);
const riskyPorts = ports.filter((p) => RISKY.has(p));
if (!ports.length) add('ports', 'Exposure', 'Public ports (Shodan index)', 'info', 'No public port index entry for this IP (or a CDN).');
else if (!ipIsTheirs) add('ports', 'Exposure', 'Public ports (Shodan index)', 'pass', `Hosted on a CDN or shared host (${aRecs[0]}); the ports in the public index belong to the host, not your business.`);
else if (riskyPorts.length || shodanVulns.length >= 3) add('ports', 'Exposure', 'Public ports (Shodan index)', 'fail', `Public index lists risky ports on ${aRecs[0]} that look like your own server: ${riskyPorts.length ? riskyPorts.join(', ') : ports.join(', ')}${shodanVulns.length ? `; ${shodanVulns.length} known flaws listed` : ''}.`, 'medium');
else add('ports', 'Exposure', 'Public ports (Shodan index)', 'pass', `Ports ${ports.join(', ')} in the public index, none of the remote-access doors.`);

const open = factors.filter((f) => f.state === 'fail' || f.state === 'warn');
const rank = { high: 0, medium: 1, low: 2 };
open.sort((a, b) => (rank[a.severity] ?? 3) - (rank[b.severity] ?? 3));
const penalty = open.reduce((n, f) => n + ({ high: 25, medium: 8, low: 2 }[f.severity] || 0), 0);
const score = Math.max(0, 100 - penalty);
const high = open.filter((f) => f.severity === 'high').length, med = open.filter((f) => f.severity === 'medium').length;
const grade = high >= 2 ? 'CRITICAL EXPOSURE' : high === 1 ? 'HIGH EXPOSURE' : med >= 3 ? 'MODERATE EXPOSURE' : open.length ? 'LOW EXPOSURE' : 'HARDENED';
const report = { domain, checkedAt: new Date().toISOString(), score, grade, total: factors.length, counts: { pass: factors.filter((f) => f.state === 'pass').length, warn: factors.filter((f) => f.state === 'warn').length, fail: factors.filter((f) => f.state === 'fail').length, info: factors.filter((f) => f.state === 'info').length }, findings: open, factors };

if (asJson) { console.log(JSON.stringify(report, null, 1)); process.exit(0); }
console.log(`\n${domain} · ${grade} · ${score}/100 · ${open.length} open of ${factors.length} checks\n`);
if (open.length) { console.log('Open findings (fix order):'); open.forEach((f, i) => console.log(`  ${i + 1}. [${(f.severity || '').toUpperCase()}] ${f.id} — ${f.text}`)); }
else console.log('No open findings. Nice.');
const done = factors.filter((f) => f.state === 'pass');
if (done.length) console.log(`\nPassing (${done.length}): ` + done.map((f) => f.label).join(', '));
console.log('\nNext: open fixes/<id>.md for each open finding (see CLAUDE.md for the guided walkthrough).');
