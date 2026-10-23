# The public footprint web tool, for a free host (Hugging Face Spaces, Render, Fly, Railway).
# It serves the recon build: domains, companies, IPs and handles only, no people lookups.
FROM python:3.12-slim

# A non-root user, which Hugging Face Spaces requires and the others are happy with.
RUN useradd -m -u 1000 app
WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

USER app

# Hosts pass the port in $PORT; Hugging Face Spaces expects 7860. FOOTPRINT_PUBLIC=1
# keeps it to the shareable build. Set FOOTPRINT_PUBLIC=0 only on a host nobody else
# can reach, to turn the person lookups back on.
ENV PORT=7860 FOOTPRINT_PUBLIC=1 PYTHONUNBUFFERED=1
EXPOSE 7860

# Give it your own keys for higher limits and the extra sources (all optional):
#   GITHUB_TOKEN, HIBP_API_KEY, OPENCORPORATES_API_KEY, OPENALEX_API_KEY
CMD ["python", "-m", "footprint.web"]
