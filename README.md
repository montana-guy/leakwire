<p align="center"><img src="docs/banner.webp" alt="leakwire: your AI remembers every key you ever gave it" width="100%"></p>
<p align="center"><img src="docs/demo.gif" alt="leakwire demo — find the keys, wipe them" width="100%"></p>

# leakwire

[![Release](https://img.shields.io/github/v/release/montana-guy/leakwire)](https://github.com/montana-guy/leakwire/releases/tag/v0.1.0)

**Every API key you ever pasted into Claude Code, Codex, Cursor or Gemini is still sitting on
your disk, in plain text.** Your AI tools save every chat, forever. leakwire finds those keys,
tells you in plain English what each one can do in the wrong hands, links you straight to the
page to kill it, and wipes the old copies.

```
$ leakwire

  leakwire  v0.1.0  ·  your AI remembers every key you ever gave it
  scanned 2,001 files (678 MB) in 19.8s across 23 places

  ✗ 3 leaked keys found in 12 files

  1. OpenAI  sk-proj…Qx7d
     risk:   Run GPT models on your bill; admin keys can manage your whole org.
     found:  Claude Code chats (9 copies)
             ~/.claude/projects/my-saas/4f1c….jsonl
     fix:    rotate it now → https://platform.openai.com/api-keys

  2. Stripe (LIVE money)  sk_live…9KpL
     risk:   Issue refunds, read customer data, move real money.
     found:  Cursor chats (2 copies)
     fix:    rotate it now → https://dashboard.stripe.com/apikeys
  …
```

*(Example output. Your numbers are your own.)*

## Install and run

```bash
pipx install git+https://github.com/montana-guy/leakwire
leakwire
```

No pipx? `pip install git+https://github.com/montana-guy/leakwire` works too.
Or clone it and run `python -m leakwire`. Pure Python standard library, nothing else to install.

## What it checks

| AI tool | Where it keeps your keys |
|---|---|
| Claude Code | chat logs, prompt history, file snapshots, backups, shell snapshots, settings |
| Codex | session logs, history, `config.toml` |
| Cursor | chat database, MCP config |
| Gemini CLI and Antigravity | chats, history, agent memory, MCP config |
| Windsurf, VS Code (Copilot, Cline, Continue), Aider | chat storage |
| Claude Desktop | MCP config |
| Your shell | PowerShell, bash, zsh history |

Plus, if you ask:

```bash
leakwire ./my-app                      # a repo or folder (.env files, committed keys)
leakwire --site https://my-app.com     # the JavaScript your live site ships to every visitor
```

It recognizes keys for OpenAI, Anthropic, OpenRouter, DeepSeek, Groq, xAI, Google/Gemini,
Hugging Face, GitHub, Stripe, AWS, Slack, Telegram, SendGrid, Twilio, Supabase, and private keys.
Obvious placeholders like `sk-xxxx` and `your_key_here` are ignored.

## Fix it

1. **Rotate first.** Delete and replace each key using the link leakwire gives you. Wiping a
   log can't un-leak a key that was already copied; rotating makes the old one worthless.
2. **Then wipe the old copies:**
   ```bash
   leakwire --fix
   ```
   Close your AI apps first. leakwire overwrites each key with `*****` in place, keeping the
   same length, so chat logs and the SQLite databases Cursor uses stay valid. It asks before
   touching anything.
3. **Next time,** give your AI the *name* of an environment variable (`$OPENAI_API_KEY`), never
   the key itself.

## Use it from your AI agent

Copy `skills/leakwire` into `~/.claude/skills/` (Claude Code) or your agent's skills folder,
then ask: *"did I leak any API keys?"* The skill tells the agent to run leakwire, explain the
results, and never repeat a full key.

## Promises

- **Nothing leaves your machine.** No telemetry, no uploads. `--site` only downloads your own pages.
- **Full keys are never printed.** Not in the report, not in `--json`.
- **Read-only unless you say `--fix`,** and even then it asks first.

Exit code is `1` when leaks are found, so `leakwire --no-ai ./repo` works in CI.

## Tests

```bash
python -m unittest discover -s tests -t .
```

The tests generate random fake keys at runtime, so this repo never contains anything that
looks like a real key.

---

<sub>Second in the wire series. See also <a href="https://github.com/montana-guy/failwire">failwire</a>: when one model fails, the wire holds.</sub>
