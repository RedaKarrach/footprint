# Changelog

## 0.2.0

- A point-and-click version: `footprint web` starts a local server and opens a page where you
  fill in a form and watch the findings stream in. Same engine, same sources, nothing leaves
  your machine. Binds to localhost by default.
- The picture: every run now opens with a plain-language roll-up of what the findings add up
  to, the single best links to open first, and what is worth closing. Derived only from the
  findings, so it never overclaims.
- Deeper and more accurate research. New sources: OpenAlex (researchers, wider than ORCID),
  Hacker News (posts by a handle, threads that name the person), GitHub code and commit search
  (where an address, handle or domain appears in public code), urlscan.io (page scans and the
  IPs a domain has used over time), and hackertarget DNS on top of crt.sh for subdomains. The
  website collector now lists the pages and files sitting in the Wayback Machine.
- Placeholder addresses scraped from pages (`you@domain.com`, `name@example.com`) are filtered
  out, so they no longer get breach-checked or shown as contacts.
- The menu and `--phone` help now spell out the expected format: country code first, like
  `+212 6 12 34 56 78`.

## 0.1.0

First release.

- A menu when run with nothing, and one command per thing you might have: `person`, `phone`,
  `email`, `username`, `domain`, `company`, `ip`, plus `find` for all of them at once.
- Nineteen collectors, run concurrently: handles on 63 sites, Gravatar, breaches (XposedOrNot,
  HIBP with a key), GitHub users and the emails in their public commits, Keybase, Bluesky,
  Wikidata, ORCID, Stack Overflow, web search (Bing, Mojeek), personal domains, DNS, RDAP
  registration, crt.sh subdomains, the website itself, Shodan InternetDB, OpenCorporates with a key.
- A second round on what the first one found: handles, addresses, sites and hosts that a
  confirmed page pointed to.
- Four confidence levels so a guess is never shown as a fact: confirmed, strong, lead, info.
- Terminal output, JSON, a single-file HTML report, and a list of queries to run by hand in
  the engines and sites that block scripts.
- Two bundled demos (`footprint demo person`, `footprint demo company`) with made-up targets,
  so the output can be seen without touching the network.
