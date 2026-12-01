"""Where AI tools quietly keep what you typed into them."""
import os
import sys
from pathlib import Path


def _appdata_dirs(home):
    """Per-OS folders where desktop apps keep their data."""
    if sys.platform == "win32":
        roaming = Path(os.environ.get("APPDATA", home / "AppData" / "Roaming"))
        return [roaming]
    if sys.platform == "darwin":
        return [home / "Library" / "Application Support"]
    return [Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))]


def ai_locations(home=None):
    """Return [(tool name, path)] for every known AI-tool data location that exists."""
    home = Path(home or Path.home())
    apps = _appdata_dirs(home)
    spots = [
        ("Claude Code chats", home / ".claude" / "projects"),
        ("Claude Code prompt history", home / ".claude" / "history.jsonl"),
        ("Claude Code file snapshots", home / ".claude" / "file-history"),
        ("Claude Code backups", home / ".claude" / "backups"),
        ("Claude Code shell snapshots", home / ".claude" / "shell-snapshots"),
        ("Claude Code settings", home / ".claude" / "settings.json"),
        ("Claude Code settings", home / ".claude" / "settings.local.json"),
        ("Claude Code config", home / ".claude.json"),
        ("Codex chats", home / ".codex" / "sessions"),
        ("Codex history", home / ".codex" / "history.jsonl"),
        ("Codex config", home / ".codex" / "config.toml"),
        ("Gemini CLI chats", home / ".gemini" / "tmp"),
        ("Gemini CLI history", home / ".gemini" / "history"),
        ("Gemini CLI settings", home / ".gemini" / "settings.json"),
        ("Antigravity chats", home / ".gemini" / "antigravity" / "conversations"),
        ("Antigravity memory", home / ".gemini" / "antigravity" / "brain"),
        ("Antigravity MCP config", home / ".gemini" / "antigravity" / "mcp"),
        ("Cursor MCP config", home / ".cursor" / "mcp.json"),
        ("Windsurf", home / ".codeium" / "windsurf"),
        ("Continue", home / ".continue"),
        ("Aider history", home / ".aider.chat.history.md"),
        ("Shell history (bash)", home / ".bash_history"),
        ("Shell history (zsh)", home / ".zsh_history"),
    ]
    for base in apps:
        spots += [
            ("Claude Desktop config", base / "Claude" / "claude_desktop_config.json"),
            ("Cursor chats", base / "Cursor" / "User" / "workspaceStorage"),
            ("Cursor chats", base / "Cursor" / "User" / "globalStorage"),
            ("Windsurf chats", base / "Windsurf" / "User" / "workspaceStorage"),
            ("Windsurf chats", base / "Windsurf" / "User" / "globalStorage"),
            ("VS Code AI chats (Copilot, Cline, Continue)", base / "Code" / "User" / "workspaceStorage"),
            ("VS Code AI chats (Copilot, Cline, Continue)", base / "Code" / "User" / "globalStorage"),
            ("Shell history (PowerShell)",
             base / "Microsoft" / "Windows" / "PowerShell" / "PSReadLine" / "ConsoleHost_history.txt"),
        ]
    seen, out = set(), []
    for name, path in spots:
        key = str(path).lower()
        if path.exists() and key not in seen:
            seen.add(key)
            out.append((name, path))
    return out


# Never worth reading: media, archives, compiled code, and tool caches full of sample keys.
SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".mp4", ".mov", ".mp3", ".wav",
    ".zip", ".gz", ".tar", ".7z", ".exe", ".dll", ".so", ".dylib", ".node", ".wasm", ".pyc",
    ".woff", ".woff2", ".ttf", ".pdf",
}
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "plugins", "cache", "Cache", "CachedData",
             "logs", "extensions", ".venv", "venv"}
MAX_FILE_BYTES = 512 * 1024 * 1024


def iter_files(path):
    """Yield every readable file under path (or path itself)."""
    path = Path(path)
    if path.is_file():
        if path.suffix.lower() not in SKIP_SUFFIXES:
            yield path
        return
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            p = Path(root) / f
            if p.suffix.lower() in SKIP_SUFFIXES:
                continue
            try:
                if p.stat().st_size <= MAX_FILE_BYTES:
                    yield p
            except OSError:
                continue
