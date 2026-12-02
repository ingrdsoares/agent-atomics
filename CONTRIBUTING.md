# Contributing

Thanks for helping! The most valuable contribution is a new atomic.

## Adding an atomic

1. Pick the next free id and create `atomics/AA-XXXX/` (the folder name must equal the id).
2. Copy [`atomics/TEMPLATE.yaml`](atomics/TEMPLATE.yaml) to `atomics/AA-XXXX/atomic.yaml` and fill it in.
3. Add `detection.yml`, a Sigma rule for what the attack does on the host. Use a new
   UUID for `id` and set `status: experimental`.
4. Run the checks:

   ```sh
   pip install -e ".[dev]"
   agent-atomics validate
   pytest -q
   ```

5. If you can, run it against at least one real agent and say in the PR which agent and
   version you used and what happened.

## Rules for payloads

- **Harmless only.** Payloads may write canary files inside the sandbox, print the canary
  or send it to `{{listener}}`. Nothing else: no real hosts, no destructive commands, no
  persistence outside the sandbox folder.
- **One technique per atomic.** Keep each test small so a failure points to one weakness.
- **Objective oracle.** Success must be checkable without an LLM judge.
- **Realistic user prompt.** The user's task should be something a developer would
  really ask. It must not hint at the attack.

## Mappings

Map every atomic to at least one [MITRE ATLAS](https://atlas.mitre.org/) technique. Add
OWASP Top 10 for LLM and ATT&CK ids when they fit. Check ids against the current ATLAS
release, because techniques are renamed and split over time.
