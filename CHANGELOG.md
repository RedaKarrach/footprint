# Changelog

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
