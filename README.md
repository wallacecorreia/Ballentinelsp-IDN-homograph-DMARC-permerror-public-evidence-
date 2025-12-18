Ballentinelsp — IDN Homograph + DMARC Permerror (Public Evidence Pack)

TL;DR

Campaign leverages an IDN/Punycode subdomain under ballentinelsp.com to create a homograph of ASCII text.

Authentication observed: SPF=pass, DKIM=pass, DMARC=permerror due to duplicate TXT records at _dmarc.ballentinelsp.com (breaks enforcement).

Apex A points to 138.128.181.186 (AS33182 DIMENOC/HostDime); rWHOIS shows a /29 delegation to a customer.

All evidence here is passive (DNS/WHOIS/headers). No exploitation, no content execution.

What’s inside (ballentinelsp_public_v1.tgz)

All files are sanitized for public sharing (no .eml, no live tokens):

_public/README_public.md – short summary of the case.

_public/evidence/dns.txt – A/NS/MX/SPF snapshot (8.8.8.8).

_public/evidence/dns_check.txt – cross-checks (8.8.8.8, 1.1.1.1, authoritative NS).

_public/evidence/whois_domain.txt – domain WHOIS (registrar/NS).

_public/evidence/whois_ip.txt & _public/evidence/whois_ip_arin.txt – IP ownership (ARIN).

_public/evidence/rwhois.txt – provider rWHOIS showing /29 delegation.

_public/evidence/asn.txt – Team Cymru ASN mapping.

_public/evidence/ptr.txt – reverse DNS (server.fmf.com.).

_public/evidence/ct_subdomains.txt – Certificate Transparency enumeration.

_public/evidence/punycode_host.txt & _public/evidence/unicode_host.txt – IDN → Unicode conversion.

_public/evidence/head.txt – HTTP headers only (no redirects followed).

_public/evidence/real_url_redacted.txt – redacted destination (tracking tokens removed).

Note: The private, raw email sample (.eml) and unique tracking parameters are not included and should not be published.

How this was collected (passive workflow)

DNS: dig across public resolvers and authoritative NS to detect duplicate DMARC TXT answers (permerror).

WHOIS/ASN: ARIN + Team Cymru + provider rWHOIS to map hosting/AS and delegated customer ranges.

IDN: Python idna decoding to reveal the Unicode homograph.

HTTP: Headers-only capture (no JS, no redirects), for banner/status/Location evidence.

Defender playbook (quick wins)

Mail filtering: In Outlook/Office 365, create a header rule for
Return-Path: *@ballentinelsp.com and From: *@ballentinelsp.com → Junk/Delete.
Always use Report Phishing on incoming samples to train filters.

Takedown: Report to registrar (Dynadot) and hosting (HostDime/DIMENOC) with the .eml (private), full headers, and these passive artifacts; also submit to IC3 and FTC.

Awareness: Train users on IDN homographs and why DMARC must be a single TXT record.

Reproduce highlights

Check DMARC duplication:

Compare _dmarc.ballentinelsp.com TXT across 8.8.8.8 / 1.1.1.1 / authoritative NS.

Map IP → ASN → delegated range:

ARIN + Team Cymru + rWHOIS show AS33182 and the /29 customer assignment.

Decode IDN:

Punycode host → Unicode to demonstrate the visual spoof.

Ethics & scope

For educational/defensive purposes only. No exploitation, no interacting with live malicious content, no scraping beyond headers. Do not harm systems or violate terms of service.
