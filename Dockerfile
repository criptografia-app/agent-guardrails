# syntax=docker/dockerfile:1
# agent-guardrails: Scan AI-agent / MCP configs for risky permissions, secrets and dangerous tools.
# Stdlib only, so no pip install step. Base image pinned by digest; Dependabot
# keeps the pin current.
#   docker build --target test .   run the unit tests inside the image
#   docker build -t agent-guardrails .       build the runtime image
FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app
WORKDIR /app

FROM base AS test
COPY . /app
RUN python -m unittest discover -s tests -p 'test_*.py' -v

FROM base AS runtime
LABEL org.opencontainers.image.title="agent-guardrails" \
      org.opencontainers.image.description="Scan AI-agent / MCP configs for risky permissions, secrets and dangerous tools" \
      org.opencontainers.image.source="https://github.com/criptografia-app/agent-guardrails" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.vendor="CRIPTOGRAFIA"
COPY agent_guardrails.py /app/
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin app
USER 10001:10001
WORKDIR /work
ENTRYPOINT ["python", "/app/agent_guardrails.py"]
