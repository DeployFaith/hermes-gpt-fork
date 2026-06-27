from __future__ import annotations

import argparse
import base64
import hmac
import importlib.metadata
import inspect
import json
import json as _json
import logging
import os
import secrets
import shlex
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

import operator_policy as op_policy
import operator_cron as op_cron
import operator_skills as op_skills
import operator_config as op_config
import operator_workspace as op_workspace
import operator_diagnostics as op_diagnostics
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Mount, Route


LOCAL_DEV_PROFILE = "local-dev"
REMOTE_PROFILE = "remote"
UNSAFE_REMOTE_ACK = "--i-understand-this-is-unsafe"
UNSAFE_REMOTE_ENV = "HERMES_GPT_UNSAFE_REMOTE_NOAUTH"
ENABLE_WRITE_ENV = "HERMES_GPT_ENABLE_WRITE"
ENABLE_MEMORY_WRITE_ENV = "HERMES_GPT_ENABLE_MEMORY_WRITE"
ENABLE_SESSION_SEARCH_ENV = "HERMES_GPT_ENABLE_SESSION_SEARCH"
ENABLE_TERMINAL_ENV = "HERMES_GPT_ENABLE_TERMINAL"
ENABLE_SAFE_COMMAND_ENV = "HERMES_GPT_ENABLE_SAFE_COMMAND"
AUTH_TOKEN_ENV = "HERMES_GPT_AUTH_TOKEN"
OAUTH_ENABLE_ENV = "HERMES_GPT_OAUTH_ENABLE"
OAUTH_ISSUER_ENV = "HERMES_GPT_OAUTH_ISSUER"
OAUTH_CLIENT_ID_ENV = "HERMES_GPT_OAUTH_CLIENT_ID"
OAUTH_CLIENT_SECRET_ENV = "HERMES_GPT_OAUTH_CLIENT_SECRET"
OAUTH_REDIRECT_URI_ENV = "HERMES_GPT_OAUTH_REDIRECT_URI"
OAUTH_SCOPE_ENV = "HERMES_GPT_OAUTH_SCOPE"
ALLOWED_ORIGINS_ENV = "HERMES_GPT_ALLOWED_ORIGINS"
NOAUTH_META = {"securitySchemes": [{"type": "noauth"}]}
OAUTH_CODE_TTL_SECONDS = 300
OAUTH_ACCESS_TOKEN_TTL_SECONDS = 3600
OAUTH_AUTH_CODES: dict[str, dict[str, Any]] = {}
OAUTH_ACCESS_TOKENS: dict[str, dict[str, Any]] = {}

_safe_logger = logging.getLogger("hermes-gpt.safe-command")

# Approved read-only command bases
ALLOWED_COMMAND_BASES = {
    "pwd", "ls", "find", "grep", "rg", "cat", "sed", "head", "tail",
    "git", "pytest", "npm", "pnpm", "godot", "python", "python3", "ruff", "make", "hermes",
}
# Specific git subcommands allowed
ALLOWED_GIT_SUBCOMMANDS = {
    "status", "diff", "log", "show", "branch", "remote", "tag", "fetch", "pull",
}
# Specific npm/pnpm/python subcommands allowed
ALLOWED_NPM_SUBCOMMANDS = {"test", "run", "list", "ls", "info", "view"}
ALLOWED_PNPM_SUBCOMMANDS = {"test", "run", "list", "ls", "info", "view"}
ALLOWED_PYTHON_SUBCOMMANDS = {"-m"}
ALLOWED_RUFF_SUBCOMMANDS = {"check", "format"}
ALLOWED_MAKE_TARGETS = {"test", "test-agency", "lint", "lint-agency", "format", "format-check"}
ALLOWED_HERMES_TOP_LEVEL = {"agency", "profile", "config"}

# Blocked command bases (absolute or relative)
BLOCKED_COMMAND_BASES = {
    "sudo", "rm", "curl", "wget", "docker", "kill", "reboot", "shutdown",
    "dd", "mkfs", "mount", "umount", "iptables", "systemctl", "service",
    "apt", "yum", "dnf", "pacman", "pip", "npm", "pnpm", "npx",
    "chmod", "chown", "chgrp", "useradd", "userdel", "usermod",
    "passwd", "shadow", "visudo", "crontab", "at",
}
# Blocked git subcommands
BLOCKED_GIT_SUBCOMMANDS = {
    "push", "commit", "add", "reset", "rebase", "merge", "checkout",
    "stash", "clean", "gc", "prune", "reflog",
}
# Shell metacharacters that must not appear anywhere
SHELL_METACHARACTERS = {";", "|", ">", "<", "&", "$", "`", "\\", "\n", "\r"}

# Paths that should never be read
SENSITIVE_PATTERNS = [
    ".env", "auth.json", "mcp-tokens", ".ssh", ".aws", "vault",
    "token", "secret", "password", "credential", "key.pem", "id_rsa",
    "id_ed25519", "id_ecdsa", "id_dsa",
]

HERMES_ROOT: Path | None = None
IMPORT_ERROR: str | None = None
file_tools: Any = None
terminal_tool: Any = None
memory_tool: Any = None
skill_manager_tool: Any = None
SessionDB: Any = None
get_hermes_home: Any = None


def eprint(message: str) -> None:
    print(message, file=sys.stderr)


def env_enabled(name: str) -> bool:
    return os.environ.get(name) == "1"


def configured_auth_token() -> str:
    return os.environ.get(AUTH_TOKEN_ENV, "").strip()


def oauth_enabled() -> bool:
    return env_enabled(OAUTH_ENABLE_ENV)


def configured_oauth_issuer() -> str:
    return os.environ.get(OAUTH_ISSUER_ENV, "").strip().rstrip("/")


def configured_oauth_client_id() -> str:
    return os.environ.get(OAUTH_CLIENT_ID_ENV, "").strip()


def configured_oauth_client_secret() -> str:
    return os.environ.get(OAUTH_CLIENT_SECRET_ENV, "").strip()


def configured_oauth_redirect_uri() -> str:
    return os.environ.get(OAUTH_REDIRECT_URI_ENV, "").strip()


def configured_oauth_scope() -> str:
    return os.environ.get(OAUTH_SCOPE_ENV, "hermes").strip() or "hermes"


def current_time() -> float:
    return time.time()


class OAuthError(RuntimeError):
    def __init__(self, error: str, description: str, *, status_code: int = 400) -> None:
        super().__init__(description)
        self.error = error
        self.description = description
        self.status_code = status_code


def auth_enabled() -> bool:
    return bool(configured_auth_token()) or oauth_enabled()


def oauth_public_base_url() -> str:
    issuer = configured_oauth_issuer()
    if not issuer:
        raise OAuthError("server_error", f"Missing {OAUTH_ISSUER_ENV}", status_code=500)
    return issuer


def oauth_resource_url() -> str:
    return f"{oauth_public_base_url()}/mcp"


def oauth_configured() -> bool:
    return all(
        [
            oauth_enabled(),
            configured_oauth_issuer(),
            configured_oauth_client_id(),
            configured_oauth_client_secret(),
            configured_oauth_redirect_uri(),
        ]
    )


def cleanup_oauth_state() -> None:
    now = current_time()
    for code, item in list(OAUTH_AUTH_CODES.items()):
        if item.get("expires_at", 0) <= now:
            OAUTH_AUTH_CODES.pop(code, None)
    for token, item in list(OAUTH_ACCESS_TOKENS.items()):
        if item.get("expires_at", 0) <= now:
            OAUTH_ACCESS_TOKENS.pop(token, None)


def issue_oauth_code(*, client_id: str, redirect_uri: str, scope: str) -> str:
    cleanup_oauth_state()
    code = secrets.token_urlsafe(32)
    OAUTH_AUTH_CODES[code] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "expires_at": current_time() + OAUTH_CODE_TTL_SECONDS,
    }
    return code


def exchange_oauth_code(*, code: str, client_id: str, redirect_uri: str) -> dict[str, Any]:
    cleanup_oauth_state()
    item = OAUTH_AUTH_CODES.pop(code, None)
    if not item:
        raise OAuthError("invalid_grant", "Invalid, expired, or already used authorization code.")
    if item.get("expires_at", 0) <= current_time():
        raise OAuthError("invalid_grant", "Authorization code expired.")
    if item.get("client_id") != client_id:
        raise OAuthError("invalid_grant", "Authorization code was not issued to this client.")
    if item.get("redirect_uri") != redirect_uri:
        raise OAuthError("invalid_grant", "Authorization code redirect_uri mismatch.")

    token = secrets.token_urlsafe(48)
    expires_at = current_time() + OAUTH_ACCESS_TOKEN_TTL_SECONDS
    OAUTH_ACCESS_TOKENS[token] = {
        "client_id": client_id,
        "scope": item.get("scope") or configured_oauth_scope(),
        "expires_at": expires_at,
    }
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": OAUTH_ACCESS_TOKEN_TTL_SECONDS,
        "scope": OAUTH_ACCESS_TOKENS[token]["scope"],
    }


def validate_static_bearer_token(token: str) -> bool:
    expected = configured_auth_token()
    return bool(expected and token and hmac.compare_digest(token, expected))


def validate_oauth_bearer_token(token: str) -> bool:
    if not oauth_enabled() or not token:
        return False
    cleanup_oauth_state()
    item = OAUTH_ACCESS_TOKENS.get(token)
    return bool(item and item.get("expires_at", 0) > current_time())


def validate_bearer_token(token: str) -> bool:
    return validate_static_bearer_token(token) or validate_oauth_bearer_token(token)


def is_loopback_host(host: str) -> bool:
    return host in {"127.0.0.1", "localhost", "::1"}


def is_hermes_root(path: Path) -> bool:
    return path.exists() and ((path / "tools").is_dir() or (path / "hermes_state.py").exists())


def candidate_roots() -> list[Path]:
    candidates: list[Path] = []
    env_home = os.environ.get("HERMES_HOME")
    if env_home:
        env_path = Path(env_home).expanduser()
        candidates.extend([env_path, env_path / "hermes-agent"])

    home = Path.home()
    candidates.extend(
        [
            home / "AppData" / "Local" / "hermes" / "hermes-agent",
            home / ".hermes" / "hermes-agent",
        ]
    )

    for package in ("hermes-agent", "hermes_agent"):
        try:
            dist = importlib.metadata.distribution(package)
            base = Path(dist.locate_file("")).resolve()
        except Exception:
            continue
        for parent in [base, *base.parents]:
            if parent.name == "hermes-agent":
                candidates.append(parent)
                break

    unique: list[Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        try:
            resolved = candidate.expanduser().resolve()
        except Exception:
            continue
        key = str(resolved).lower()
        if key not in seen:
            unique.append(resolved)
            seen.add(key)
    return unique


def find_hermes_root() -> Path:
    for candidate in candidate_roots():
        if is_hermes_root(candidate):
            return candidate
    raise RuntimeError("Could not find a Hermes Agent source root with a tools directory.")


def add_path_once(path: Path, *, prepend: bool = True) -> None:
    value = str(path)
    existing = {str(Path(p).resolve()).lower() for p in sys.path if p}
    if str(path.resolve()).lower() not in existing:
        if prepend:
            sys.path.insert(0, value)
        else:
            sys.path.append(value)


def add_hermes_to_syspath(root: Path) -> None:
    add_path_once(root)
    if os.name == "nt":
        site_packages = root / "venv" / "Lib" / "site-packages"
    else:
        candidates = sorted((root / "venv" / "lib").glob("python*/site-packages")) if (root / "venv" / "lib").exists() else []
        site_packages = candidates[0] if candidates else root / "venv" / "lib" / "site-packages"
    if site_packages.exists():
        # Keep Hermes' bundled dependencies available for Hermes internals, but do
        # not let them shadow the MCP SDK used to run this sidecar.
        add_path_once(site_packages, prepend=False)


def import_hermes() -> None:
    global HERMES_ROOT, IMPORT_ERROR, file_tools, terminal_tool, memory_tool
    global skill_manager_tool, SessionDB, get_hermes_home
    try:
        HERMES_ROOT = find_hermes_root()
        add_hermes_to_syspath(HERMES_ROOT)
        from tools import file_tools as ft
        from tools import memory_tool as mt
        from tools import terminal_tool as tt

        file_tools = ft
        terminal_tool = tt
        memory_tool = mt

        try:
            from tools import skill_manager_tool as smt

            skill_manager_tool = smt
        except Exception as exc:
            eprint(f"hermes-gpt: skill manager unavailable: {exc}")

        try:
            from hermes_state import SessionDB as SDB
            from hermes_state import get_hermes_home as ghh

            SessionDB = SDB
            get_hermes_home = ghh
        except Exception as exc:
            eprint(f"hermes-gpt: session search unavailable: {exc}")
    except Exception as exc:
        IMPORT_ERROR = str(exc)
        eprint(f"hermes-gpt: Hermes imports failed: {exc}")


def call_with_supported_kwargs(func: Any, **kwargs: Any) -> Any:
    params = inspect.signature(func).parameters
    supported = {key: value for key, value in kwargs.items() if key in params}
    return func(**supported)


def expand_path(value: str | None) -> str | None:
    if value is None:
        return None
    return str(Path(value).expanduser())


def require_imports() -> None:
    if IMPORT_ERROR:
        raise RuntimeError(f"Hermes imports are unavailable: {IMPORT_ERROR}")
    missing = [
        name
        for name, module in {
            "file_tools": file_tools,
            "terminal_tool": terminal_tool,
            "memory_tool": memory_tool,
        }.items()
        if module is None
    ]
    if missing:
        raise RuntimeError(f"Hermes imports are unavailable: missing {', '.join(missing)}")


def skill_roots() -> list[Path]:
    roots: list[Path] = []
    hermes_home = None
    if callable(get_hermes_home):
        try:
            hermes_home = Path(get_hermes_home())
        except Exception:
            hermes_home = None
    if hermes_home is None:
        env_home = os.environ.get("HERMES_HOME")
        hermes_home = Path(env_home).expanduser() if env_home else Path.home() / ".hermes"

    roots.append(hermes_home / "skills")
    profiles = hermes_home / "profiles"
    if profiles.exists():
        roots.extend(path / "skills" for path in profiles.iterdir() if path.is_dir())
    if HERMES_ROOT:
        roots.append(HERMES_ROOT / "skills")

    unique: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        try:
            resolved = root.expanduser().resolve()
        except Exception:
            continue
        key = str(resolved).lower()
        if resolved.exists() and key not in seen:
            unique.append(resolved)
            seen.add(key)
    return unique


def parse_skill_doc(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    name = path.parent.name
    description = ""
    body = text
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) >= 3:
            body = parts[2]
            for line in parts[1].splitlines():
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                key = key.strip().lower()
                value = value.strip().strip("'\"")
                if key == "name" and value:
                    name = value
                elif key == "description" and value:
                    description = value
    if not description:
        for line in body.splitlines():
            clean = line.strip().lstrip("#").strip()
            if clean:
                description = clean[:180]
                break
    return {"name": name, "description": description, "path": str(path)}


def discover_skills() -> list[dict[str, str]]:
    skills: list[dict[str, str]] = []
    for root in skill_roots():
        for skill_md in root.rglob("SKILL.md"):
            try:
                skills.append(parse_skill_doc(skill_md))
            except Exception as exc:
                eprint(f"hermes-gpt: could not read skill {skill_md}: {exc}")
    return sorted(skills, key=lambda item: (item["name"].lower(), item["path"].lower()))


def clean_error(tool_name: str, exc: Exception) -> RuntimeError:
    eprint(f"hermes-gpt: {tool_name} failed: {exc}")
    return RuntimeError(f"{tool_name} failed: {exc}")


from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

import_hermes()


def tool_meta(extra: dict[str, Any] | None = None) -> dict[str, Any]:
    meta = dict(NOAUTH_META)
    if extra:
        meta.update(extra)
    return meta


def hermes_read_file(path: str, offset: int = 1, limit: int = 500) -> str:
    """Read a file with line numbers and pagination. Returns file content with line numbers. Use offset/limit for large files."""
    try:
        require_imports()
        return file_tools.read_file_tool(path=expand_path(path), offset=offset, limit=limit)
    except Exception as exc:
        raise clean_error("hermes_read_file", exc) from exc


def hermes_write_file(path: str, content: str) -> str:
    """Write content to a file, completely replacing existing content. Creates parent directories automatically. OVERWRITES the entire file."""
    try:
        require_imports()
        return file_tools.write_file_tool(path=expand_path(path), content=content)
    except Exception as exc:
        raise clean_error("hermes_write_file", exc) from exc


def hermes_patch(
    path: str,
    old_string: str,
    new_string: str,
    replace_all: bool = False,
) -> str:
    """Find and replace text in a file. Finds old_string and replaces it with new_string. Use replace_all=true to replace all occurrences."""
    try:
        require_imports()
        return call_with_supported_kwargs(
            file_tools.patch_tool,
            mode="replace",
            path=expand_path(path),
            old_string=old_string,
            new_string=new_string,
            replace_all=replace_all,
        )
    except Exception as exc:
        raise clean_error("hermes_patch", exc) from exc


def hermes_search_files(
    pattern: str,
    target: str = "content",
    path: str = ".",
    file_glob: str | None = None,
    limit: int = 50,
) -> str:
    """Search file contents or find files by name. target='content' searches inside files, target='files' finds files by name."""
    try:
        require_imports()
        return call_with_supported_kwargs(
            file_tools.search_tool,
            pattern=pattern,
            target=target,
            path=expand_path(path),
            file_glob=file_glob,
            limit=limit,
        )
    except Exception as exc:
        raise clean_error("hermes_search_files", exc) from exc


def hermes_run_command(command: str, timeout: int = 30, workdir: str | None = None) -> str:
    try:
        require_imports()
        if not env_enabled(ENABLE_TERMINAL_ENV):
            raise RuntimeError(f"Terminal execution is disabled. Set {ENABLE_TERMINAL_ENV}=1 to enable it.")
        capped_timeout = max(1, min(int(timeout), 120))
        return call_with_supported_kwargs(
            terminal_tool.terminal_tool,
            command=command,
            timeout=capped_timeout,
            workdir=expand_path(workdir),
        )
    except Exception as exc:
        raise clean_error("hermes_run_command", exc) from exc


def hermes_safe_command(command: str, workdir: str = ".", timeout: int = 30) -> str:
    """Run a safe read-only shell command. Limited to approved commands like ls, grep, git status, find, head, tail, pytest. Blocked: sudo, rm, curl, docker, etc."""
    import os as _os
    from pathlib import Path as _Path

    result = {
        "exit_code": None,
        "stdout": "",
        "stderr": "",
        "resolved_workdir": "",
        "allowed": False,
        "denial_reason": "",
    }

    # Check gate
    if not env_enabled(ENABLE_SAFE_COMMAND_ENV):
        result["denial_reason"] = f"Safe command is disabled. Set {ENABLE_SAFE_COMMAND_ENV}=1 to enable."
        _safe_logger.warning("DENY (gate disabled): %s", command)
        return _json.dumps(result)

    # Check for shell metacharacters
    for ch in SHELL_METACHARACTERS:
        if ch in command:
            result["denial_reason"] = f"Blocked shell metacharacter: {ch!r}"
            _safe_logger.warning("DENY (metachar %r): %s", ch, command)
            return _json.dumps(result)

    # Parse argv safely (never shell=True)
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        result["denial_reason"] = f"Could not parse command: {exc}"
        _safe_logger.warning("DENY (parse error): %s", command)
        return _json.dumps(result)

    if not argv:
        result["denial_reason"] = "Empty command."
        return _json.dumps(result)

    cmd_base = _os.path.basename(argv[0])

    # Block explicitly dangerous commands
    if cmd_base in BLOCKED_COMMAND_BASES:
        result["denial_reason"] = f"Blocked command: {cmd_base}"
        _safe_logger.warning("DENY (blocked base): %s", command)
        return _json.dumps(result)

    # Check allowlist
    if cmd_base not in ALLOWED_COMMAND_BASES:
        result["denial_reason"] = f"Command not in allowlist: {cmd_base}"
        _safe_logger.warning("DENY (not allowed): %s", command)
        return _json.dumps(result)

    # Subcommand checks for git, npm, pnpm, python
    if cmd_base == "git" and len(argv) >= 2:
        subcmd = argv[1]
        if subcmd in BLOCKED_GIT_SUBCOMMANDS:
            result["denial_reason"] = f"Blocked git subcommand: {subcmd}"
            _safe_logger.warning("DENY (blocked git): %s", command)
            return _json.dumps(result)
        if subcmd not in ALLOWED_GIT_SUBCOMMANDS:
            result["denial_reason"] = f"Git subcommand not allowed: {subcmd}"
            _safe_logger.warning("DENY (git subcmd): %s", command)
            return _json.dumps(result)

    if cmd_base == "ruff" and len(argv) >= 2:
        if argv[1] not in ALLOWED_RUFF_SUBCOMMANDS:
            result["denial_reason"] = f"ruff subcommand not allowed: {argv[1]}"
            _safe_logger.warning("DENY (ruff): %s", command)
            return _json.dumps(result)

    if cmd_base == "make" and len(argv) >= 2:
        if argv[1] not in ALLOWED_MAKE_TARGETS:
            result["denial_reason"] = f"make target not allowed: {argv[1]}"
            _safe_logger.warning("DENY (make): %s", command)
            return _json.dumps(result)

    if cmd_base == "hermes" and len(argv) >= 2:
        if argv[1] not in ALLOWED_HERMES_TOP_LEVEL:
            result["denial_reason"] = f"hermes command not allowed: {argv[1]}"
            _safe_logger.warning("DENY (hermes): %s", command)
            return _json.dumps(result)

    if cmd_base == "npm" and len(argv) >= 2:
        if argv[1] not in ALLOWED_NPM_SUBCOMMANDS:
            result["denial_reason"] = f"npm subcommand not allowed: {argv[1]}"
            _safe_logger.warning("DENY (npm): %s", command)
            return _json.dumps(result)

    if cmd_base == "pnpm" and len(argv) >= 2:
        if argv[1] not in ALLOWED_PNPM_SUBCOMMANDS:
            result["denial_reason"] = f"pnpm subcommand not allowed: {argv[1]}"
            _safe_logger.warning("DENY (pnpm): %s", command)
            return _json.dumps(result)

    if cmd_base in {"python", "python3"}:
        if len(argv) >= 2 and argv[1] in ALLOWED_PYTHON_SUBCOMMANDS:
            if len(argv) >= 3 and argv[2] != "pytest":
                result["denial_reason"] = f"python -m only allowed for pytest, got: {argv[2]}"
                _safe_logger.warning("DENY (python -m): %s", command)
                return _json.dumps(result)
        else:
            result["denial_reason"] = "python only allowed with -m pytest"
            _safe_logger.warning("DENY (python): %s", command)
            return _json.dumps(result)

    # Check for sensitive file access in arguments
    for arg in argv[1:]:
        arg_lower = arg.lower()
        for pattern in SENSITIVE_PATTERNS:
            if pattern in arg_lower:
                result["denial_reason"] = f"Blocked: accessing sensitive path matching '{pattern}'"
                _safe_logger.warning("DENY (sensitive %s): %s", pattern, command)
                return _json.dumps(result)

    # Resolve and validate workdir
    resolved_workdir = str(_Path(workdir).expanduser().resolve())
    result["resolved_workdir"] = resolved_workdir

    # Workdir must be under home, /tmp, or /var/tmp for safety
    home = str(_Path.home())
    allowed_roots = [home, "/tmp", "/var/tmp"]
    if not any(resolved_workdir.startswith(root) for root in allowed_roots):
        result["denial_reason"] = f"Workdir outside approved roots: {resolved_workdir}"
        _safe_logger.warning("DENY (workdir): %s in %s", command, resolved_workdir)
        return _json.dumps(result)

    # Cap timeout
    capped_timeout = max(1, min(int(timeout), 60))
    result["allowed"] = True

    # Execute
    _safe_logger.info("ALLOW: %s in %s", command, resolved_workdir)
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=capped_timeout,
            cwd=resolved_workdir,
        )
        result["exit_code"] = proc.returncode
        result["stdout"] = proc.stdout[:50000]
        result["stderr"] = proc.stderr[:50000]
    except subprocess.TimeoutExpired:
        result["exit_code"] = -1
        result["stderr"] = f"Command timed out after {capped_timeout}s"
    except Exception as exc:
        result["exit_code"] = -1
        result["stderr"] = str(exc)

    return _json.dumps(result)


def hermes_memory(
    action: str,
    target: str = "memory",
    content: str | None = None,
    old_text: str | None = None,
) -> str:
    """Manage persistent memory. Actions: 'search' (always allowed), 'add'/'replace'/'remove' (require HERMES_GPT_ENABLE_MEMORY_WRITE=1)."""
    try:
        require_imports()
        if action not in {"add", "replace", "remove", "search"}:
            raise RuntimeError("Unsupported memory action. Use add, replace, remove, or search.")
        if action in {"add", "replace", "remove"} and not env_enabled(ENABLE_MEMORY_WRITE_ENV):
            raise RuntimeError(f"Memory write actions are disabled. Set {ENABLE_MEMORY_WRITE_ENV}=1 to enable them.")
        return memory_tool.memory_tool(action=action, target=target, content=content, old_text=old_text)
    except Exception as exc:
        raise clean_error("hermes_memory", exc) from exc


def hermes_skill_list() -> str:
    """List all available Hermes skills with names and descriptions."""
    try:
        require_imports()
        skills = discover_skills()
        if not skills:
            return "No Hermes skills found."
        # Deduplicate by name, keeping the first (user-level skills take priority)
        seen_names: set[str] = set()
        unique_skills: list[dict[str, str]] = []
        for skill in skills:
            if skill["name"].lower() not in seen_names:
                seen_names.add(skill["name"].lower())
                unique_skills.append(skill)
        lines = []
        for skill in unique_skills:
            desc = f" - {skill['description']}" if skill["description"] else ""
            lines.append(f"- {skill['name']}{desc}\n  {skill['path']}")
        return "\n".join(lines)
    except Exception as exc:
        raise clean_error("hermes_skill_list", exc) from exc


def hermes_skill_view(name: str) -> str:
    """View the full content of a specific Hermes skill by name."""
    try:
        require_imports()
        query = name.strip().lower()
        matches = [
            skill for skill in discover_skills()
            if skill["name"].lower() == query or Path(skill["path"]).parent.name.lower() == query
        ]
        if not matches:
            return f"No skill matched {name!r}."
        if len(matches) > 1:
            return "Multiple skills matched:\n" + "\n".join(f"- {m['name']}: {m['path']}" for m in matches)
        skill_path = Path(matches[0]["path"])
        # Size guard: if file > 80KB, return bounded chunk with guidance
        MAX_VIEW_BYTES = 80_000
        file_size = skill_path.stat().st_size
        if file_size > MAX_VIEW_BYTES:
            text = skill_path.read_text(encoding="utf-8", errors="replace")
            return text[:MAX_VIEW_BYTES] + f"\n\n--- TRUNCATED (showing {MAX_VIEW_BYTES} of {file_size} bytes). Use hermes_read_file for specific sections. ---"
        return skill_path.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        raise clean_error("hermes_skill_view", exc) from exc


def hermes_session_search(query: str, limit: int = 20, offset: int = 0) -> str:
    try:
        require_imports()
        if SessionDB is None:
            return "Hermes session search is unavailable in this install: SessionDB import failed."
        db = SessionDB(read_only=True)
        if not hasattr(db, "search_messages"):
            return "Hermes session search is unavailable in this install: search_messages API is missing."
        rows = db.search_messages(query=query, limit=limit, offset=offset)
        if not rows:
            return "No matching Hermes session messages found."
        rendered = []
        for row in rows:
            session_id = row.get("session_id", "")
            role = row.get("role", "")
            content = (row.get("content") or "").replace("\r", " ").replace("\n", " ")
            rendered.append(f"- {session_id} [{role}] {content[:500]}")
        return "\n".join(rendered)
    except Exception as exc:
        message = f"Hermes session search is unavailable in this install: {exc}"
        eprint(f"hermes-gpt: {message}")
        return message


# ---------------------------------------------------------------------------
# Operator / Owner Mode tools
# ---------------------------------------------------------------------------
#
# These wrap the operator_* modules. They are registered unconditionally
# (so MCP clients can see them and understand why they refuse), but
# mutating tools refuse unless the operator policy is explicitly enabled.
#
# Read-only tools (policy/status/audit_tail, cron list/status, skill diff,
# config get, env status, gateway status, git status/diff) work at any
# enabled level. Mutating tools refuse without sufficient level + apply_mode.


def _hermes_root_for_operator() -> Path | None:
    """Return the Hermes data root for operator operations.

    This intentionally normalizes profile-scoped HERMES_HOME values back to the
    shared Hermes data root so operator/profile tools never treat a profile
    directory or the hermes-agent source checkout as the global root.
    """
    return _default_hermes_root()


def _default_hermes_root() -> Path | None:
    """Return the default Hermes root path (the data root, not the agent source)."""
    env_home = os.environ.get("HERMES_HOME")
    if env_home:
        normalized = op_policy.normalize_hermes_data_root(Path(env_home).expanduser())
        if normalized is not None:
            return normalized
    # The Hermes data root is ~/.hermes (Windows: ~/AppData/Local/hermes).
    # The agent source root lives next to it under hermes-agent/ and is not
    # the same path.
    for cand in [
        Path.home() / "AppData" / "Local" / "hermes",
        Path.home() / ".hermes",
    ]:
        try:
            if cand.is_dir():
                return cand
        except OSError:
            continue
    # Final fallback: ~/.hermes even if it doesn't exist (so tests that
    # monkeypatch this can still pass profile_root into the operator tools).
    return Path.home() / ".hermes"


def _active_profile_name() -> str:
    """Return the active Hermes profile name, or 'default'."""
    try:
        env_home = os.environ.get("HERMES_HOME")
        if env_home:
            p = Path(env_home).expanduser().resolve()
            parts = p.parts
            if "profiles" in parts:
                idx = parts.index("profiles")
                if idx + 1 < len(parts):
                    return parts[idx + 1]
        return "default"
    except Exception:
        return "default"


# --- Policy / status / audit (always registered, read-only) ---------------


def hermes_operator_policy() -> str:
    """Return the current operator policy summary. Read-only. Never secrets."""
    try:
        policy = op_policy.OperatorPolicy()
        summary = policy.to_summary()
        summary["success"] = True
        return json.dumps(summary, indent=2)
    except Exception as exc:
        return json.dumps(
            op_policy.error_from_exception(
                exc,
                layer="operator",
                code="POLICY_SUMMARY_ERROR",
                suggested_action="Check operator environment variables.",
            ),
            indent=2,
        )


def hermes_operator_status() -> str:
    """Return operator runtime status. Read-only. Never secrets."""
    try:
        policy = op_policy.OperatorPolicy()
        project_path = str(Path(__file__).resolve().parent)
        agent_root = str(HERMES_ROOT) if HERMES_ROOT else None
        default_root = str(_default_hermes_root()) if _default_hermes_root() else None
        active_profile = _active_profile_name()

        # Discover registered operator tools by checking this module's
        # attributes. We list the names we explicitly register below.
        registered = [
            "hermes_operator_policy",
            "hermes_operator_status",
            "hermes_operator_audit_tail",
            "hermes_operator_doctor",
            "hermes_operator_snapshot",
            "hermes_release_doctor",
            "hermes_operator_recover",
            "hermes_cron_list",
            "hermes_cron_status",
            "hermes_skill_diff",
            "hermes_config_get",
            "hermes_env_status",
            "hermes_gateway_status",
            "hermes_git_status",
            "hermes_git_diff",
            "hermes_cron_run",
            "hermes_cron_pause",
            "hermes_cron_copy",
            "hermes_cron_move",
            "hermes_skill_create",
            "hermes_skill_edit",
            "hermes_skill_patch",
            "hermes_skill_write_file",
            "hermes_skill_copy",
            "hermes_skill_sync_to_default",
            "hermes_skill_delete",
            "hermes_config_set",
            "hermes_config_patch",
            "hermes_env_set_nonsecret",
            "hermes_env_copy_nonsecret",
            "hermes_gateway_restart",
            "hermes_workspace_read",
            "hermes_workspace_patch",
            "hermes_workspace_write_file",
            "hermes_workspace_run_test",
            "hermes_owner_run_command",
            "hermes_owner_patch",
            "hermes_owner_write_file",
        ]
        result = {
            "success": True,
            "hermes_gpt_project_path": project_path,
            "hermes_agent_root": agent_root,
            "default_hermes_root": default_root,
            "active_profile": active_profile,
            "enabled": policy.enabled,
            "level": policy.level,
            "apply_mode": policy.apply_mode,
            "owner_mode_ready": policy.owner_mode_ready,
            "registered_operator_tools": registered,
            "audit_log_path": str(op_policy.audit_log_path()),
        }
        return json.dumps(result, indent=2)
    except Exception as exc:
        return json.dumps(
            op_policy.error_from_exception(
                exc,
                layer="operator",
                code="OPERATOR_STATUS_ERROR",
                suggested_action="Check HERMES_HOME and operator environment variables.",
            ),
            indent=2,
        )


def hermes_operator_audit_tail(limit: int = 20) -> str:
    """Return the last ``limit`` audit records. Read-only."""
    try:
        records = op_policy.audit_tail(limit=limit)
        return json.dumps(
            {"success": True, "count": len(records), "records": records}, indent=2
        )
    except Exception as exc:
        return json.dumps(
            op_policy.error_from_exception(
                exc,
                layer="audit",
                code="AUDIT_TAIL_ERROR",
                suggested_action="Check audit log path and permissions.",
            ),
            indent=2,
        )


def hermes_operator_doctor(profile: str = "default") -> str:
    """Run a read-only health check across operator surfaces."""
    return op_diagnostics.hermes_operator_doctor(
        profile=profile, hermes_root=_default_hermes_root()
    )


def hermes_operator_snapshot(profile: str = "default") -> str:
    """Return a single current-state summary of the operator."""
    return op_diagnostics.hermes_operator_snapshot(
        profile=profile, hermes_root=_default_hermes_root()
    )


def hermes_release_doctor(workdir: str | None = None, full_tests: bool = False, timeout: int = 180) -> str:
    """Check whether the repo/operator is safe to ship."""
    return op_diagnostics.hermes_release_doctor(
        workdir=workdir, full_tests=full_tests, timeout=timeout
    )


def hermes_operator_recover(profile: str = "default", apply: bool = False) -> str:
    """Conservative recovery sequence. Dry-run by default."""
    return op_diagnostics.hermes_operator_recover(
        profile=profile, apply=apply, hermes_root=_default_hermes_root()
    )


# --- Cron wrappers (pass hermes_root through) ----------------------------


def hermes_cron_list(profile: str = "default", include_disabled: bool = False) -> str:
    return op_cron.hermes_cron_list(
        profile=profile, include_disabled=include_disabled,
        hermes_root=_default_hermes_root(),
    )


def hermes_cron_status(profile: str = "default") -> str:
    return op_cron.hermes_cron_status(profile=profile, hermes_root=_default_hermes_root())


def hermes_cron_run(profile: str = "default", job_id: str = "", dry_run: bool = True) -> str:
    return op_cron.hermes_cron_run(
        profile=profile, job_id=job_id, dry_run=dry_run,
        hermes_root=_default_hermes_root(),
    )


def hermes_cron_pause(profile: str = "default", job_id: str = "", reason: str = "", dry_run: bool = True) -> str:
    return op_cron.hermes_cron_pause(
        profile=profile, job_id=job_id, reason=reason, dry_run=dry_run,
        hermes_root=_default_hermes_root(),
    )


def hermes_cron_copy(source_profile: str, target_profile: str, job_id: str, dry_run: bool = True) -> str:
    return op_cron.hermes_cron_copy(
        source_profile=source_profile, target_profile=target_profile,
        job_id=job_id, dry_run=dry_run, hermes_root=_default_hermes_root(),
    )


def hermes_cron_move(
    source_profile: str,
    target_profile: str,
    job_id: str,
    pause_source: bool = True,
    test_run_target: bool = False,
    dry_run: bool = True,
) -> str:
    return op_cron.hermes_cron_move(
        source_profile=source_profile, target_profile=target_profile,
        job_id=job_id, pause_source=pause_source,
        test_run_target=test_run_target, dry_run=dry_run,
        hermes_root=_default_hermes_root(),
    )


# --- Skill wrappers ------------------------------------------------------


def hermes_skill_diff(
    profile: str = "default",
    name: str = "",
    proposed_content: str | None = None,
    old_string: str | None = None,
    new_string: str | None = None,
    file_path: str = "SKILL.md",
) -> str:
    return op_skills.hermes_skill_diff(
        profile=profile, name=name, proposed_content=proposed_content,
        old_string=old_string, new_string=new_string, file_path=file_path,
        hermes_root=_default_hermes_root(),
    )


def hermes_skill_create(profile: str = "default", name: str = "", content: str = "", dry_run: bool = True) -> str:
    return op_skills.hermes_skill_create(
        profile=profile, name=name, content=content, dry_run=dry_run,
        hermes_root=_default_hermes_root(),
    )


def hermes_skill_edit(profile: str = "default", name: str = "", content: str = "", dry_run: bool = True) -> str:
    return op_skills.hermes_skill_edit(
        profile=profile, name=name, content=content, dry_run=dry_run,
        hermes_root=_default_hermes_root(),
    )


def hermes_skill_patch(
    profile: str = "default",
    name: str = "",
    old_string: str = "",
    new_string: str = "",
    file_path: str = "SKILL.md",
    replace_all: bool = False,
    dry_run: bool = True,
) -> str:
    return op_skills.hermes_skill_patch(
        profile=profile, name=name, old_string=old_string, new_string=new_string,
        file_path=file_path, replace_all=replace_all, dry_run=dry_run,
        hermes_root=_default_hermes_root(),
    )


def hermes_skill_write_file(
    profile: str = "default",
    name: str = "",
    file_path: str = "",
    file_content: str = "",
    dry_run: bool = True,
) -> str:
    return op_skills.hermes_skill_write_file(
        profile=profile, name=name, file_path=file_path,
        file_content=file_content, dry_run=dry_run,
        hermes_root=_default_hermes_root(),
    )


def hermes_skill_copy(source_profile: str, target_profile: str, name: str, dry_run: bool = True) -> str:
    return op_skills.hermes_skill_copy(
        source_profile=source_profile, target_profile=target_profile,
        name=name, dry_run=dry_run, hermes_root=_default_hermes_root(),
    )


def hermes_skill_sync_to_default(source_profile: str, name: str, dry_run: bool = True) -> str:
    return op_skills.hermes_skill_sync_to_default(
        source_profile=source_profile, name=name, dry_run=dry_run,
        hermes_root=_default_hermes_root(),
    )


def hermes_skill_delete(profile: str = "default", name: str = "", dry_run: bool = True) -> str:
    return op_skills.hermes_skill_delete(
        profile=profile, name=name, dry_run=dry_run,
        hermes_root=_default_hermes_root(),
    )


# --- Config / env wrappers -----------------------------------------------


def hermes_config_get(profile: str = "default", key_path: str | None = None) -> str:
    return op_config.hermes_config_get(
        profile=profile, key_path=key_path, hermes_root=_default_hermes_root(),
    )


def hermes_config_set(profile: str = "default", key_path: str = "", value: Any = None, dry_run: bool = True) -> str:
    return op_config.hermes_config_set(
        profile=profile, key_path=key_path, value=value, dry_run=dry_run,
        hermes_root=_default_hermes_root(),
    )


def hermes_config_patch(profile: str = "default", old_string: str = "", new_string: str = "", dry_run: bool = True) -> str:
    return op_config.hermes_config_patch(
        profile=profile, old_string=old_string, new_string=new_string,
        dry_run=dry_run, hermes_root=_default_hermes_root(),
    )


def hermes_env_status(profile: str = "default", keys: list[str] | None = None) -> str:
    return op_config.hermes_env_status(
        profile=profile, keys=keys, hermes_root=_default_hermes_root(),
    )


def hermes_env_set_nonsecret(profile: str = "default", key: str = "", value: str = "", dry_run: bool = True) -> str:
    return op_config.hermes_env_set_nonsecret(
        profile=profile, key=key, value=value, dry_run=dry_run,
        hermes_root=_default_hermes_root(),
    )


def hermes_env_copy_nonsecret(source_profile: str, target_profile: str, key: str, dry_run: bool = True) -> str:
    return op_config.hermes_env_copy_nonsecret(
        source_profile=source_profile, target_profile=target_profile,
        key=key, dry_run=dry_run, hermes_root=_default_hermes_root(),
    )


# --- Gateway / workspace / git / owner wrappers --------------------------


def hermes_gateway_status(profile: str = "default") -> str:
    return op_workspace.hermes_gateway_status(
        profile=profile, hermes_root=_default_hermes_root(),
    )


def hermes_gateway_restart(profile: str = "default", dry_run: bool = True) -> str:
    return op_workspace.hermes_gateway_restart(
        profile=profile, dry_run=dry_run, hermes_root=_default_hermes_root(),
    )


def hermes_workspace_read(path: str, offset: int = 1, limit: int = 500) -> str:
    return op_workspace.hermes_workspace_read(path=path, offset=offset, limit=limit)


def hermes_workspace_patch(
    path: str,
    old_string: str,
    new_string: str,
    replace_all: bool = False,
    dry_run: bool = True,
) -> str:
    return op_workspace.hermes_workspace_patch(
        path=path, old_string=old_string, new_string=new_string,
        replace_all=replace_all, dry_run=dry_run,
    )


def hermes_workspace_write_file(path: str, content: str, dry_run: bool = True) -> str:
    return op_workspace.hermes_workspace_write_file(
        path=path, content=content, dry_run=dry_run,
    )


def hermes_workspace_run_test(command: str, workdir: str | None = None, timeout: int = 120, dry_run: bool = True) -> str:
    return op_workspace.hermes_workspace_run_test(
        command=command, workdir=workdir, timeout=timeout, dry_run=dry_run,
    )


def hermes_git_status(workdir: str) -> str:
    return op_workspace.hermes_git_status(workdir=workdir)


def hermes_git_diff(workdir: str, pathspec: str | None = None, stat: bool = False) -> str:
    return op_workspace.hermes_git_diff(workdir=workdir, pathspec=pathspec, stat=stat)


def hermes_owner_run_command(command: str, timeout: int = 120, workdir: str | None = None, dry_run: bool = True) -> str:
    return op_workspace.hermes_owner_run_command(
        command=command, timeout=timeout, workdir=workdir, dry_run=dry_run,
    )


def hermes_owner_patch(
    path: str,
    old_string: str,
    new_string: str,
    replace_all: bool = False,
    dry_run: bool = True,
) -> str:
    return op_workspace.hermes_owner_patch(
        path=path, old_string=old_string, new_string=new_string,
        replace_all=replace_all, dry_run=dry_run,
    )


def hermes_owner_write_file(path: str, content: str, dry_run: bool = True) -> str:
    return op_workspace.hermes_owner_write_file(path=path, content=content, dry_run=dry_run)


def build_server(
    *,
    host: str = "127.0.0.1",
    port: int = 7677,
    http: bool = False,
    include_local_settings: bool = False,
) -> FastMCP:
    server = FastMCP(
        "hermes-gpt",
        host=host,
        port=port,
        streamable_http_path="/mcp",
        sse_path="/sse",
        message_path="/messages/",
        stateless_http=http,
        json_response=http,
        transport_security=TransportSecuritySettings(
            allowed_hosts=[
                host,
                f"{host}:{port}",
                "127.0.0.1",
                f"127.0.0.1:{port}",
                "localhost",
                f"localhost:{port}",
                "hermes.tail6c8d50.ts.net",
                "hermes.tail6c8d50.ts.net:443",
            ],
            allowed_origins=allowed_origins(),
        ),
    )
    register_tools(server)
    return server


def register_tools(server: FastMCP) -> None:
    server.add_tool(hermes_read_file, meta=tool_meta())
    server.add_tool(hermes_search_files, meta=tool_meta())
    server.add_tool(hermes_memory, meta=tool_meta())
    server.add_tool(hermes_skill_list, meta=tool_meta())
    server.add_tool(hermes_skill_view, meta=tool_meta())

    if env_enabled(ENABLE_WRITE_ENV):
        server.add_tool(hermes_write_file, meta=tool_meta())
        server.add_tool(hermes_patch, meta=tool_meta())
    if env_enabled(ENABLE_SAFE_COMMAND_ENV):
        server.add_tool(hermes_safe_command, meta=tool_meta())
    if env_enabled(ENABLE_TERMINAL_ENV):
        server.add_tool(hermes_run_command, meta=tool_meta())
    if env_enabled(ENABLE_SESSION_SEARCH_ENV):
        server.add_tool(hermes_session_search, meta=tool_meta())

    # --- Operator / Owner Mode tools -----------------------------------
    #
    # Read-only tools are always registered. Mutating tools are registered
    # unconditionally too (per spec: "register with refusal so the user can
    # see why unavailable") — the wrappers above return a JSON error string
    # when the operator policy is not enabled / level is insufficient /
    # apply_mode is dry_run / owner ack is missing.
    server.add_tool(hermes_operator_policy, meta=tool_meta())
    server.add_tool(hermes_operator_status, meta=tool_meta())
    server.add_tool(hermes_operator_audit_tail, meta=tool_meta())
    server.add_tool(hermes_operator_doctor, meta=tool_meta())
    server.add_tool(hermes_operator_snapshot, meta=tool_meta())
    server.add_tool(hermes_release_doctor, meta=tool_meta())
    server.add_tool(hermes_operator_recover, meta=tool_meta())

    # Cron
    server.add_tool(hermes_cron_list, meta=tool_meta())
    server.add_tool(hermes_cron_status, meta=tool_meta())
    server.add_tool(hermes_cron_run, meta=tool_meta())
    server.add_tool(hermes_cron_pause, meta=tool_meta())
    server.add_tool(hermes_cron_copy, meta=tool_meta())
    server.add_tool(hermes_cron_move, meta=tool_meta())

    # Skills
    server.add_tool(hermes_skill_diff, meta=tool_meta())
    server.add_tool(hermes_skill_create, meta=tool_meta())
    server.add_tool(hermes_skill_edit, meta=tool_meta())
    server.add_tool(hermes_skill_patch, meta=tool_meta())
    server.add_tool(hermes_skill_write_file, meta=tool_meta())
    server.add_tool(hermes_skill_copy, meta=tool_meta())
    server.add_tool(hermes_skill_sync_to_default, meta=tool_meta())
    server.add_tool(hermes_skill_delete, meta=tool_meta())

    # Config / env
    server.add_tool(hermes_config_get, meta=tool_meta())
    server.add_tool(hermes_config_set, meta=tool_meta())
    server.add_tool(hermes_config_patch, meta=tool_meta())
    server.add_tool(hermes_env_status, meta=tool_meta())
    server.add_tool(hermes_env_set_nonsecret, meta=tool_meta())
    server.add_tool(hermes_env_copy_nonsecret, meta=tool_meta())

    # Gateway / workspace / git / owner
    server.add_tool(hermes_gateway_status, meta=tool_meta())
    server.add_tool(hermes_gateway_restart, meta=tool_meta())
    server.add_tool(hermes_workspace_read, meta=tool_meta())
    server.add_tool(hermes_workspace_patch, meta=tool_meta())
    server.add_tool(hermes_workspace_write_file, meta=tool_meta())
    server.add_tool(hermes_workspace_run_test, meta=tool_meta())
    server.add_tool(hermes_git_status, meta=tool_meta())
    server.add_tool(hermes_git_diff, meta=tool_meta())
    server.add_tool(hermes_owner_run_command, meta=tool_meta())
    server.add_tool(hermes_owner_patch, meta=tool_meta())
    server.add_tool(hermes_owner_write_file, meta=tool_meta())


async def health_root(request: Request) -> JSONResponse:
    return JSONResponse({"status": "ok", "server": "hermes-gpt", "mcp_path": "/mcp"})


def oauth_not_found() -> JSONResponse:
    return JSONResponse({"error": "oauth_disabled"}, status_code=404)


def oauth_error_response(exc: OAuthError) -> JSONResponse:
    headers = {"Cache-Control": "no-store"}
    if exc.error == "invalid_client":
        headers["WWW-Authenticate"] = "Basic"
    return JSONResponse(
        {"error": exc.error, "error_description": exc.description},
        status_code=exc.status_code,
        headers=headers,
    )


async def oauth_protected_resource_metadata(request: Request) -> JSONResponse:
    if not oauth_enabled():
        return oauth_not_found()
    try:
        return JSONResponse(
            {
                "resource": oauth_resource_url(),
                "authorization_servers": [oauth_public_base_url()],
                "bearer_methods_supported": ["header"],
                "scopes_supported": [configured_oauth_scope()],
            }
        )
    except OAuthError as exc:
        return oauth_error_response(exc)


async def oauth_authorization_server_metadata(request: Request) -> JSONResponse:
    if not oauth_enabled():
        return oauth_not_found()
    try:
        issuer = oauth_public_base_url()
        scope = configured_oauth_scope()
        return JSONResponse(
            {
                "issuer": issuer,
                "authorization_endpoint": f"{issuer}/oauth/authorize",
                "token_endpoint": f"{issuer}/oauth/token",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code"],
                "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
                "scopes_supported": [scope],
            }
        )
    except OAuthError as exc:
        return oauth_error_response(exc)


def append_query_params(url: str, params: dict[str, str]) -> str:
    parsed = urllib.parse.urlparse(url)
    query_items = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query_items.extend((key, value) for key, value in params.items() if value != "")
    return urllib.parse.urlunparse(parsed._replace(query=urllib.parse.urlencode(query_items)))


async def oauth_authorize(request: Request) -> JSONResponse | RedirectResponse:
    if not oauth_enabled():
        return oauth_not_found()
    if not oauth_configured():
        return oauth_error_response(OAuthError("server_error", "OAuth is enabled but required configuration is missing.", status_code=500))

    params = request.query_params
    client_id = params.get("client_id", "")
    redirect_uri = params.get("redirect_uri", "")
    response_type = params.get("response_type", "")
    state = params.get("state", "")
    requested_scope = params.get("scope", "")
    configured_scope = configured_oauth_scope()
    scope = requested_scope or configured_scope

    if client_id != configured_oauth_client_id():
        return oauth_error_response(OAuthError("invalid_client", "Unknown OAuth client.", status_code=401))
    if redirect_uri != configured_oauth_redirect_uri():
        return oauth_error_response(OAuthError("invalid_request", "redirect_uri does not match configured callback URL."))
    if response_type != "code":
        return oauth_error_response(OAuthError("unsupported_response_type", "Only response_type=code is supported."))
    if scope != configured_scope:
        return oauth_error_response(OAuthError("invalid_scope", "Requested scope is not supported."))

    code = issue_oauth_code(client_id=client_id, redirect_uri=redirect_uri, scope=scope)
    redirect_params = {"code": code}
    if state:
        redirect_params["state"] = state
    return RedirectResponse(append_query_params(redirect_uri, redirect_params), status_code=302)


def form_value(form: dict[str, list[str]], name: str) -> str:
    values = form.get(name) or []
    return values[0] if values else ""


def parse_client_credentials(request: Request, form: dict[str, list[str]]) -> tuple[str, str]:
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("basic "):
        encoded = auth_header.split(" ", 1)[1].strip()
        try:
            decoded = base64.b64decode(encoded).decode("utf-8")
        except Exception as exc:
            raise OAuthError("invalid_client", f"Invalid client_secret_basic credentials: {exc}", status_code=401) from exc
        client_id, separator, client_secret = decoded.partition(":")
        if not separator:
            raise OAuthError("invalid_client", "Invalid client_secret_basic credentials.", status_code=401)
        return urllib.parse.unquote(client_id), urllib.parse.unquote(client_secret)
    return form_value(form, "client_id"), form_value(form, "client_secret")


async def oauth_token(request: Request) -> JSONResponse:
    if not oauth_enabled():
        return oauth_not_found()
    if not oauth_configured():
        return oauth_error_response(OAuthError("server_error", "OAuth is enabled but required configuration is missing.", status_code=500))

    body = (await request.body()).decode("utf-8")
    form = urllib.parse.parse_qs(body, keep_blank_values=True)
    try:
        grant_type = form_value(form, "grant_type")
        if grant_type != "authorization_code":
            raise OAuthError("unsupported_grant_type", "Only authorization_code grants are supported.")

        client_id, client_secret = parse_client_credentials(request, form)
        if not (
            hmac.compare_digest(client_id, configured_oauth_client_id())
            and hmac.compare_digest(client_secret, configured_oauth_client_secret())
        ):
            raise OAuthError("invalid_client", "Invalid OAuth client credentials.", status_code=401)

        token_response = exchange_oauth_code(
            code=form_value(form, "code"),
            client_id=client_id,
            redirect_uri=form_value(form, "redirect_uri"),
        )
        return JSONResponse(token_response, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})
    except OAuthError as exc:
        return oauth_error_response(exc)


def allowed_origins() -> list[str]:
    origins = ["https://chatgpt.com"]
    env_origins = os.environ.get(ALLOWED_ORIGINS_ENV, "")
    if env_origins:
        origins.extend(origin.strip() for origin in env_origins.split(",") if origin.strip())
    return origins


class DefaultMcpAcceptMiddleware:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") == "http" and scope.get("path") == "/mcp":
            headers = list(scope.get("headers") or [])
            accept_indexes = [idx for idx, (key, _value) in enumerate(headers) if key.lower() == b"accept"]
            if not accept_indexes:
                headers.append((b"accept", b"application/json, text/event-stream"))
                scope = {**scope, "headers": headers}
            else:
                value = headers[accept_indexes[-1]][1].decode("latin-1")
                if value.strip() == "*/*":
                    headers[accept_indexes[-1]] = (b"accept", b"application/json, text/event-stream")
                    scope = {**scope, "headers": headers}
        await self.app(scope, receive, send)


class BearerAuthMiddleware:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if not auth_enabled() or scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "")
        path = scope.get("path", "")
        public_paths = {
            "/",
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-authorization-server",
            "/oauth/authorize",
            "/oauth/token",
        }
        if method == "OPTIONS" or path in public_paths:
            await self.app(scope, receive, send)
            return

        headers = {key.lower(): value for key, value in scope.get("headers") or []}
        header_value = headers.get(b"authorization", b"").decode("latin-1")
        prefix = "bearer "
        supplied = header_value[len(prefix):].strip() if header_value.lower().startswith(prefix) else ""

        if not supplied or not validate_bearer_token(supplied):
            response = JSONResponse(
                {"error": "unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await response(scope, receive, send)
            return

        await self.app(scope, receive, send)


def build_asgi_app(server: FastMCP, *, http: bool) -> Any:
    raw_mcp_app = server.streamable_http_app() if http else server.sse_app()
    mcp_app = DefaultMcpAcceptMiddleware(raw_mcp_app)
    app = Starlette(
        routes=[
            Route("/", health_root, methods=["GET"]),
            Route("/.well-known/oauth-protected-resource", oauth_protected_resource_metadata, methods=["GET"]),
            Route("/.well-known/oauth-authorization-server", oauth_authorization_server_metadata, methods=["GET"]),
            Route("/oauth/authorize", oauth_authorize, methods=["GET"]),
            Route("/oauth/token", oauth_token, methods=["POST"]),
            Mount("/", app=mcp_app),
        ],
        lifespan=raw_mcp_app.router.lifespan_context,
    )
    authenticated_app = BearerAuthMiddleware(app)
    return CORSMiddleware(
        authenticated_app,
        allow_origins=allowed_origins(),
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
        max_age=86400,
    )


mcp = build_server()


def main() -> None:
    parser = argparse.ArgumentParser(description="Hermes Agent MCP sidecar.")
    parser.add_argument("--http", action="store_true", help="Run streamable HTTP transport instead of stdio.")
    parser.add_argument("--sse", action="store_true", help="Run legacy SSE transport instead of stdio.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=7677)
    parser.add_argument("--cert", help="Path to SSL certificate file (enables HTTPS)")
    parser.add_argument("--key", help="Path to SSL key file (enables HTTPS)")
    parser.add_argument(
        "--profile",
        choices=[LOCAL_DEV_PROFILE, REMOTE_PROFILE],
        default=LOCAL_DEV_PROFILE,
        help="Release safety profile. Remote no-auth is refused unless explicitly acknowledged.",
    )
    parser.add_argument(
        UNSAFE_REMOTE_ACK,
        action="store_true",
        dest="unsafe_remote_ack",
        help="Allow remote profile without auth. For experiments only; not release-safe.",
    )
    args = parser.parse_args()

    if args.http and args.sse:
        raise SystemExit("Choose only one of --http or --sse.")
    remote_unsafe_noauth = args.unsafe_remote_ack and env_enabled(UNSAFE_REMOTE_ENV)
    if args.profile == REMOTE_PROFILE and not (auth_enabled() or remote_unsafe_noauth):
        raise SystemExit(
            f"Remote profile requires {AUTH_TOKEN_ENV} or {OAUTH_ENABLE_ENV}=1 with OAuth client settings. "
            f"For temporary experiments only, pass {UNSAFE_REMOTE_ACK} and set {UNSAFE_REMOTE_ENV}=1."
        )
    if args.profile == LOCAL_DEV_PROFILE and not is_loopback_host(args.host) and not auth_enabled():
        eprint(
            "WARNING: local-dev profile is bound to a non-loopback host without auth. "
            "Set HERMES_GPT_AUTH_TOKEN before exposing hermes-gpt."
        )
    if args.profile == REMOTE_PROFILE and remote_unsafe_noauth:
        eprint("WARNING: remote no-auth mode is explicitly unsafe and intended only for temporary experiments.")

    transport = "streamable-http" if args.http else "sse" if args.sse else "stdio"
    server = build_server(host=args.host, port=args.port, http=args.http)
    if transport == "stdio":
        eprint("hermes-gpt MCP server starting in stdio mode.")
        server.run(transport="stdio")
    else:
        path = "/mcp" if args.http else "/sse"
        eprint(f"hermes-gpt MCP server running at http://{args.host}:{args.port}{path}")

        # Run with uvicorn instead of FastMCP.run() so TLS can be enabled for
        # local-only testing when cert/key are provided.
        import uvicorn
        app = build_asgi_app(server, http=args.http)

        uvicorn.run(
            app,
            host=args.host,
            port=args.port,
            ssl_certfile=args.cert if args.cert else None,
            ssl_keyfile=args.key if args.key else None,
            proxy_headers=True,
            forwarded_allow_ips="*",
        )


if __name__ == "__main__":
    main()
