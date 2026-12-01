---
name: leakwire
description: Check this machine for API keys that AI coding tools (Claude Code, Codex, Cursor, Gemini CLI, Antigravity, Windsurf, Continue) saved in their chat logs, history and configs, explain each one in plain English, and help rotate and wipe them. Use when the user asks whether their keys are leaked, safe, or exposed, or after they pasted a key into a chat.
---

# leakwire

Run the scanner and read its JSON. It never prints full keys, only masked ones.

```
leakwire --json
```

If the `leakwire` command isn't installed, run `python -m leakwire --json` from a clone of
https://github.com/montana-guy/leakwire, or install it with
`pipx install git+https://github.com/montana-guy/leakwire`.

To also check a project folder or a deployed site, add it: `leakwire --json ./my-app --site https://my-app.com`.

## Then tell the user

1. How many keys leaked and from which services, one line each, with the masked value and
   which AI tool kept a copy.
2. That every key listed must be rotated: give each `rotate_url`. Wiping logs does not
   un-leak a key that may already have been copied; only rotating makes the old one worthless.
3. Offer to wipe the old copies with `leakwire --fix`. Only run it after the user says yes,
   and after they've closed their AI apps. It asks for confirmation; pass `--yes` only when
   the user has explicitly agreed in this conversation.

## Rules

- Never print, log, or repeat a full key, even if you find one some other way.
- Never send keys or scan results anywhere off this machine.
- Exit code 1 just means leaks were found; it is not an error.
