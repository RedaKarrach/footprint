# Putting footprint online, for free

This is for the **public build**: the one that looks up domains, companies, IPs and
handles. It does not look people up by name, phone or email, on purpose. That part
stays on your own machine (`footprint web`, no flags).

Every host below is free and needs an account, which only you can make. None of them
lets a tool deploy itself anonymously, so these are the few clicks you do yourself.
The repository already has everything they need: a `Dockerfile`, a `render.yaml`, and
this guide.

Before you start: it works with no keys, but it is much better with a `GITHUB_TOKEN`
(code search, higher GitHub limits). Each host has a box for environment variables;
`GITHUB_TOKEN`, `HIBP_API_KEY`, `OPENCORPORATES_API_KEY` and `OPENALEX_API_KEY` are all
optional and all go there.

## Hugging Face Spaces (free, no credit card)

The simplest free option, and the one that does not ask for a card.

1. Make an account at huggingface.co, then go to **huggingface.co/new-space**.
2. Name it `footprint`, pick **Docker** as the SDK and the **Blank** template, set it
   Public, and create it.
3. The Space is a git repo. Point it at this project: in the Space's **Settings**, under
   "Repository", you can't import directly, so the quickest path is to add two files to
   the Space (use its web editor, **Files -> Add file**):
   - Copy this repo's `Dockerfile` in as-is.
   - Add a `README.md` whose top matches `deploy/huggingface-README.md` in this repo
     (the `app_port: 7860` line is what Spaces needs).
   Then add the `src/`, `pyproject.toml` and the project `README.md`, or, far easier,
   just push this whole repo to the Space's git remote:

   ```bash
   git clone https://huggingface.co/spaces/<your-user>/footprint hf-footprint
   cd hf-footprint
   git pull https://github.com/RedaKarrach/footprint master
   cp ../path-to/deploy/huggingface-README.md README.md   # adds the Spaces header
   git add -A && git commit -m "footprint space" && git push
   ```
4. The Space builds the Docker image and goes live at
   `https://<your-user>-footprint.hf.space`. Share that link.

## Render (free, deploys straight from GitHub)

1. Make an account at render.com and connect your GitHub.
2. **New -> Blueprint**, choose the `RedaKarrach/footprint` repo. Render reads
   `render.yaml` and sets up the service.
3. Click **Apply**. In a few minutes it is live at `https://footprint-xxxx.onrender.com`.

Free Render services sleep after 15 minutes idle and take ~30s to wake on the next
visit. That is fine for a tool you share now and then.

## Fly.io or Railway

Both read the `Dockerfile` directly. With the Fly CLI:

```bash
fly launch --dockerfile Dockerfile --now
```

Railway: **New Project -> Deploy from GitHub repo**, pick this repo, done. (Railway's
free tier is a trial credit; Fly asks for a card even on the free allowance.)

## A custom domain (the .io you mentioned)

Once any of the above is live, buy the domain and point it at the host:
- Hugging Face: a Space can have a custom domain on the paid tier; on free, share the
  `.hf.space` link.
- Render: **Settings -> Custom Domains**, add your domain, set the CNAME it shows you at
  your registrar. Free.
- So the usual recipe is Render (or Fly) for the app, your registrar for the `.io`, one
  CNAME record between them.

## What the public instance will and will not do

- It answers: domains (DNS, subdomains, registration, the site, hosts, urlscan),
  companies, IP addresses, and whether a handle exists on the sites it checks.
- It refuses: looking a person up by name, phone or email. The page says so, and the
  server enforces it even if someone crafts the request by hand.
- It rate-limits each visitor (about a dozen lookups per ten minutes) so one person
  cannot drain the shared API budget.

If you want an instance that does the person lookups too, run it somewhere only you can
reach and set `FOOTPRINT_PUBLIC=0`. Do not put that on a public link.
