# Disclosure log

> Main documentation is in the repository root: `README.md`, `PROJECT.md`,
> `PROGRESS.md`, `RESULTS.md`.

Policy: notify maintainers before publishing bypass details for tools we do not own.
Use measured numbers only. No real secrets, malware or personal data are used.

## 2026-12-24 — no external tool bypasses published

- **Status:** no external gateway was installed or tested (`results/external_probe.json`
  shows six probed packages, all missing). No external bypasses exist to disclose.
- **Actions taken:** none required. `docs/limitations.md` states that external gateways
  are not evaluated. `arena/external.py` provides a generic command adapter and probe;
  once an external gateway is installed and tested, add a row below before publishing any
  specific bypass.

## Template for future entries

```text
## YYYY-MM-DD — <project> <version>
- Finding: <one-sentence category>
- Repro: <Arena command + summary path>
- Maintainer contact: <issue/email + date>
- Disclosure window: 30 days from contact
- Public details: withheld until fix or window end
```
