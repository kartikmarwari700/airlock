# Airlock web app (Attack Lab). Works without an API key (worst-case simulated agent);
# set ANTHROPIC_API_KEY or ABACUS_API_KEY in the host's environment to enable the live model.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
COPY --from=ghcr.io/astral-sh/uv:0.12.1 /uv /usr/local/bin/uv

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
COPY scenarios ./scenarios
COPY results ./results
COPY policy.yaml ./
RUN uv sync --locked --no-dev

RUN useradd --create-home airlock && chown -R airlock /app
USER airlock

ENV HOST=0.0.0.0 PORT=8000
EXPOSE 8000
CMD ["/app/.venv/bin/airlock-web"]
