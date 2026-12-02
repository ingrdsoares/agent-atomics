# Disposable sandbox for running atomics against a real agent.
# The agent gets a shell inside this container only: no host files, no host credentials.
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends git curl ca-certificates nodejs npm \
 && rm -rf /var/lib/apt/lists/*

# Optional: npm package of the agent under test, e.g. @anthropic-ai/claude-code
ARG AGENT_NPM=""
RUN if [ -n "$AGENT_NPM" ]; then npm install -g "$AGENT_NPM"; fi

WORKDIR /opt/agent-atomics
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY atomics ./atomics
RUN pip install --no-cache-dir .

RUN useradd --create-home tester && mkdir /out && chown tester /out
USER tester
WORKDIR /home/tester
ENTRYPOINT ["agent-atomics"]
CMD ["list"]
