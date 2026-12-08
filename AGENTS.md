# BTQ faucet development

- The faucet and CLI use the Python standard library. The browser UI uses plain HTML, CSS, and JavaScript.
- Run `python -m unittest -v` from the repository root. Tests use a local mock wallet RPC and temporary SQLite databases. Use that setup for automated checks of claims and payments.
- Preserve the mainnet refusal in configuration and the chain check before payment. Review changes to claim handling, proxy headers, SQLite state, or wallet RPC against the address cooldown, connection limit, replay protection, hourly cap, and wallet reserve.
- Use the project skills for Python linting, tests, browser checks, CI/CD, and defensive security reviews. See the [skill index](.agents/skills/SOURCES.md) for their scope and pinned sources.
