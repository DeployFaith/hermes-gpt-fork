import asyncio
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

import server


GATE_ENVS = [
    server.ENABLE_WRITE_ENV,
    server.ENABLE_MEMORY_WRITE_ENV,
    server.ENABLE_SESSION_SEARCH_ENV,
    server.ENABLE_TERMINAL_ENV,
    server.ENABLE_SAFE_COMMAND_ENV,
    server.AUTH_TOKEN_ENV,
    server.OAUTH_ENABLE_ENV,
    server.OAUTH_ISSUER_ENV,
    server.OAUTH_CLIENT_ID_ENV,
    server.OAUTH_CLIENT_SECRET_ENV,
    server.OAUTH_REDIRECT_URI_ENV,
    server.OAUTH_SCOPE_ENV,
    server.UNSAFE_REMOTE_ENV,
]


def clear_gate_envs(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in GATE_ENVS:
        monkeypatch.delenv(name, raising=False)


def tool_names(mcp_server) -> list[str]:
    tools = asyncio.run(mcp_server.list_tools())
    return sorted(tool.name for tool in tools)


def tools_by_name(mcp_server):
    tools = asyncio.run(mcp_server.list_tools())
    return {tool.name: tool for tool in tools}


def test_default_tool_surface_is_read_or_local_metadata_only(monkeypatch):
    clear_gate_envs(monkeypatch)

    built = server.build_server()
    names = tool_names(built)

    # Original read-only / local-metadata tools must still be present.
    for required in [
        "hermes_memory",
        "hermes_read_file",
        "hermes_search_files",
        "hermes_skill_list",
        "hermes_skill_view",
    ]:
        assert required in names

    # Broad mutating tools must NOT be exposed without their env flags.
    for forbidden in [
        "hermes_write_file",
        "hermes_patch",
        "hermes_run_command",
        "hermes_session_search",
    ]:
        assert forbidden not in names

    # Operator / Owner Mode tools are always registered (with refusal when
    # the policy is disabled). Verify the core read-only + representative
    # mutating tools are present.
    for operator_tool in [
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
        "hermes_skill_create",
        "hermes_owner_run_command",
    ]:
        assert operator_tool in names

    for tool in tools_by_name(built).values():
        assert tool.meta == {"securitySchemes": [{"type": "noauth"}]}


def test_write_tools_are_gated_by_enable_write(monkeypatch):
    clear_gate_envs(monkeypatch)
    assert "hermes_write_file" not in tool_names(server.build_server())
    assert "hermes_patch" not in tool_names(server.build_server())

    monkeypatch.setenv(server.ENABLE_WRITE_ENV, "1")
    names = tool_names(server.build_server())

    assert "hermes_write_file" in names
    assert "hermes_patch" in names


def test_safe_command_tool_is_gated_by_enable_safe_command(monkeypatch):
    clear_gate_envs(monkeypatch)
    assert "hermes_safe_command" not in tool_names(server.build_server())

    monkeypatch.setenv(server.ENABLE_SAFE_COMMAND_ENV, "1")
    assert "hermes_safe_command" in tool_names(server.build_server())


def test_raw_terminal_and_session_search_absent_when_unset(monkeypatch):
    clear_gate_envs(monkeypatch)
    names = tool_names(server.build_server())

    assert "hermes_run_command" not in names
    assert "hermes_session_search" not in names


def test_env_gates_expose_high_risk_tools(monkeypatch):
    clear_gate_envs(monkeypatch)
    monkeypatch.setenv(server.ENABLE_WRITE_ENV, "1")
    monkeypatch.setenv(server.ENABLE_TERMINAL_ENV, "1")
    monkeypatch.setenv(server.ENABLE_SESSION_SEARCH_ENV, "1")
    monkeypatch.setenv(server.ENABLE_SAFE_COMMAND_ENV, "1")

    names = tool_names(server.build_server())

    assert "hermes_write_file" in names
    assert "hermes_patch" in names
    assert "hermes_run_command" in names
    assert "hermes_session_search" in names
    assert "hermes_safe_command" in names


def test_memory_write_actions_are_disabled_by_default(monkeypatch):
    clear_gate_envs(monkeypatch)
    monkeypatch.setattr(server, "require_imports", lambda: None)
    monkeypatch.setattr(
        server,
        "memory_tool",
        SimpleNamespace(memory_tool=lambda **kwargs: "should not be called"),
    )

    with pytest.raises(RuntimeError, match=server.ENABLE_MEMORY_WRITE_ENV):
        server.hermes_memory(action="add", target="memory", content="x")


def test_memory_search_remains_available(monkeypatch):
    clear_gate_envs(monkeypatch)
    captured = {}

    def fake_memory_tool(**kwargs):
        captured.update(kwargs)
        return "memory search ok"

    monkeypatch.setattr(server, "require_imports", lambda: None)
    monkeypatch.setattr(server, "memory_tool", SimpleNamespace(memory_tool=fake_memory_tool))

    assert server.hermes_memory(action="search", target="memory") == "memory search ok"
    assert captured["action"] == "search"


def test_terminal_direct_call_is_disabled_by_default(monkeypatch):
    clear_gate_envs(monkeypatch)
    monkeypatch.setattr(server, "require_imports", lambda: None)
    monkeypatch.setattr(
        server,
        "terminal_tool",
        SimpleNamespace(terminal_tool=lambda **kwargs: "should not be called"),
    )

    with pytest.raises(RuntimeError, match=server.ENABLE_TERMINAL_ENV):
        server.hermes_run_command("echo nope")


def test_terminal_timeout_is_capped_when_enabled(monkeypatch):
    clear_gate_envs(monkeypatch)
    monkeypatch.setenv(server.ENABLE_TERMINAL_ENV, "1")
    captured = {}

    def fake_terminal_tool(command, timeout=None, workdir=None):
        captured.update({"command": command, "timeout": timeout, "workdir": workdir})
        return "ok"

    monkeypatch.setattr(server, "require_imports", lambda: None)
    monkeypatch.setattr(server, "terminal_tool", SimpleNamespace(terminal_tool=fake_terminal_tool))

    assert server.hermes_run_command("echo ok", timeout=999) == "ok"
    assert captured["timeout"] == 120


def test_allowed_safe_command_runs_read_only_allowlisted_command(monkeypatch):
    clear_gate_envs(monkeypatch)
    monkeypatch.setenv(server.ENABLE_SAFE_COMMAND_ENV, "1")
    captured = {}

    def fake_run(argv, capture_output, text, timeout, cwd):
        captured.update(
            {
                "argv": argv,
                "capture_output": capture_output,
                "text": text,
                "timeout": timeout,
                "cwd": cwd,
            }
        )
        return SimpleNamespace(returncode=0, stdout="listing", stderr="")

    monkeypatch.setattr(server.subprocess, "run", fake_run)

    result = json.loads(server.hermes_safe_command("ls -la", workdir="/tmp"))

    assert result["allowed"] is True
    assert result["exit_code"] == 0
    assert result["stdout"] == "listing"
    assert captured["argv"] == ["ls", "-la"]
    assert captured["cwd"] == "/tmp"


@pytest.mark.parametrize(
    ("command", "reason"),
    [
        ("sudo ls", "Blocked command: sudo"),
        ("rm -rf /", "Blocked command: rm"),
        ("git push", "Blocked git subcommand: push"),
    ],
)
def test_safe_command_blocks_dangerous_commands(monkeypatch, command, reason):
    clear_gate_envs(monkeypatch)
    monkeypatch.setenv(server.ENABLE_SAFE_COMMAND_ENV, "1")

    result = json.loads(server.hermes_safe_command(command, workdir="/tmp"))

    assert result["allowed"] is False
    assert result["denial_reason"] == reason


def test_safe_command_rejects_workdir_outside_approved_roots(monkeypatch):
    clear_gate_envs(monkeypatch)
    monkeypatch.setenv(server.ENABLE_SAFE_COMMAND_ENV, "1")

    result = json.loads(server.hermes_safe_command("ls", workdir="/etc"))

    assert result["allowed"] is False
    assert "outside approved roots" in result["denial_reason"]


def test_safe_command_timeout_is_capped(monkeypatch):
    clear_gate_envs(monkeypatch)
    monkeypatch.setenv(server.ENABLE_SAFE_COMMAND_ENV, "1")
    captured = {}

    def fake_run(argv, capture_output, text, timeout, cwd):
        captured["timeout"] = timeout
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(server.subprocess, "run", fake_run)

    result = json.loads(server.hermes_safe_command("ls", workdir="/tmp", timeout=999))

    assert result["allowed"] is True
    assert captured["timeout"] == 60


def test_safe_command_blocks_shell_metacharacters(monkeypatch):
    clear_gate_envs(monkeypatch)
    monkeypatch.setenv(server.ENABLE_SAFE_COMMAND_ENV, "1")

    result = json.loads(server.hermes_safe_command("ls; rm -rf /", workdir="/tmp"))

    assert result["allowed"] is False
    assert "Blocked shell metacharacter" in result["denial_reason"]


def test_safe_command_blocks_sensitive_file_access(monkeypatch):
    clear_gate_envs(monkeypatch)
    monkeypatch.setenv(server.ENABLE_SAFE_COMMAND_ENV, "1")

    result = json.loads(server.hermes_safe_command("cat .env", workdir="/tmp"))

    assert result["allowed"] is False
    assert "sensitive path" in result["denial_reason"]


def test_chatgpt_compatible_tool_descriptions_and_patch_schema(monkeypatch):
    clear_gate_envs(monkeypatch)
    monkeypatch.setenv(server.ENABLE_WRITE_ENV, "1")
    monkeypatch.setenv(server.ENABLE_SAFE_COMMAND_ENV, "1")

    tools = tools_by_name(server.build_server())
    required_tools = {
        "hermes_memory",
        "hermes_read_file",
        "hermes_search_files",
        "hermes_skill_list",
        "hermes_skill_view",
        "hermes_write_file",
        "hermes_patch",
        "hermes_safe_command",
    }

    assert required_tools.issubset(set(tools)), f"Missing tools: {required_tools - set(tools)}"
    for tool_name in required_tools:
        assert tools[tool_name].description.strip(), f"{tool_name} is missing a description"

    patch_schema = tools["hermes_patch"].inputSchema
    assert "mode" not in patch_schema.get("properties", {})


def test_remote_profile_requires_explicit_unsafe_ack(monkeypatch):
    clear_gate_envs(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["server.py", "--http", "--profile", "remote"])

    with pytest.raises(SystemExit, match=server.AUTH_TOKEN_ENV):
        server.main()


def test_default_hermes_root_normalizes_profile_scoped_env(monkeypatch):
    monkeypatch.setenv(
        "HERMES_HOME", r"C:\Users\asimo\AppData\Local\hermes\profiles\hermes-senior-engineer"
    )
    assert server._default_hermes_root() == Path(r"C:\Users\asimo\AppData\Local\hermes")
    assert server._hermes_root_for_operator() == Path(r"C:\Users\asimo\AppData\Local\hermes")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_http(port: int, path: str = "/") -> str:
    deadline = time.time() + 10
    last_error = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=2) as response:
                return response.read().decode("utf-8")
        except Exception as exc:
            last_error = exc
            time.sleep(0.25)
    raise AssertionError(f"HTTP MCP server did not respond: {last_error}")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


NO_REDIRECT_OPENER = urllib.request.build_opener(NoRedirect)


def oauth_test_env() -> dict[str, str]:
    return {
        server.OAUTH_ENABLE_ENV: "1",
        server.OAUTH_ISSUER_ENV: "https://hermes.tail6c8d50.ts.net",
        server.OAUTH_CLIENT_ID_ENV: "chatgpt-hermes-vps",
        server.OAUTH_CLIENT_SECRET_ENV: "unit-test-client-secret",
        server.OAUTH_REDIRECT_URI_ENV: "https://chatgpt.com/aip/g-test/oauth/callback",
        server.OAUTH_SCOPE_ENV: "hermes",
    }


def http_json(port: int, path: str) -> dict:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=2) as response:
        return json.loads(response.read().decode("utf-8"))


def oauth_authorize_code(port: int, *, state: str = "state-123") -> str:
    env = oauth_test_env()
    query = urllib.parse.urlencode(
        {
            "client_id": env[server.OAUTH_CLIENT_ID_ENV],
            "redirect_uri": env[server.OAUTH_REDIRECT_URI_ENV],
            "response_type": "code",
            "state": state,
            "scope": env[server.OAUTH_SCOPE_ENV],
        }
    )
    request = urllib.request.Request(f"http://127.0.0.1:{port}/oauth/authorize?{query}")
    with pytest.raises(urllib.error.HTTPError) as redirect:
        NO_REDIRECT_OPENER.open(request, timeout=2)
    assert redirect.value.code in {302, 303, 307}
    location = redirect.value.headers["location"]
    parsed = urllib.parse.urlparse(location)
    params = urllib.parse.parse_qs(parsed.query)
    assert location.startswith(env[server.OAUTH_REDIRECT_URI_ENV])
    assert params["state"] == [state]
    return params["code"][0]


def oauth_exchange_code(port: int, code: str, *, include_basic: bool = False) -> dict:
    env = oauth_test_env()
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": env[server.OAUTH_REDIRECT_URI_ENV],
    }
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if include_basic:
        import base64

        credentials = f"{env[server.OAUTH_CLIENT_ID_ENV]}:{env[server.OAUTH_CLIENT_SECRET_ENV]}".encode()
        headers["Authorization"] = "Basic " + base64.b64encode(credentials).decode("ascii")
    else:
        form["client_id"] = env[server.OAUTH_CLIENT_ID_ENV]
        form["client_secret"] = env[server.OAUTH_CLIENT_SECRET_ENV]
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/oauth/token",
        data=urllib.parse.urlencode(form).encode("utf-8"),
        method="POST",
        headers=headers,
    )
    with urllib.request.urlopen(request, timeout=2) as response:
        return json.loads(response.read().decode("utf-8"))


@pytest.fixture
def http_server_process(monkeypatch):
    processes = []

    def start(*, extra_env: dict[str, str] | None = None):
        port = free_port()
        env = os.environ.copy()
        for name in GATE_ENVS:
            env.pop(name, None)
        if extra_env:
            env.update(extra_env)
        proc = subprocess.Popen(
            [sys.executable, "server.py", "--http", "--host", "127.0.0.1", "--port", str(port)],
            cwd=os.path.dirname(__file__),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        processes.append(proc)
        wait_for_http(port, "/")
        return port, proc

    yield start

    for proc in processes:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def test_http_root_and_cors_preflight(http_server_process):
    port, _proc = http_server_process()

    root = json.loads(wait_for_http(port, "/"))
    assert root == {"status": "ok", "server": "hermes-gpt", "mcp_path": "/mcp"}

    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        method="OPTIONS",
        headers={
            "Origin": "https://chatgpt.com",
            "Access-Control-Request-Method": "POST",
        },
    )
    with urllib.request.urlopen(request, timeout=2) as response:
        assert response.status == 200
        assert response.headers["access-control-allow-origin"] == "https://chatgpt.com"


def test_http_auth_token_required_for_mcp_when_configured(http_server_process):
    port, _proc = http_server_process(extra_env={server.AUTH_TOKEN_ENV: "test-secret"})
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "1"},
        },
    }
    data = json.dumps(payload).encode("utf-8")

    unauthenticated = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        data=data,
        method="POST",
        headers={"Content-Type": "application/json", "Origin": "https://chatgpt.com"},
    )
    with pytest.raises(urllib.error.HTTPError) as unauth_error:
        urllib.request.urlopen(unauthenticated, timeout=2)
    assert unauth_error.value.code == 401
    assert unauth_error.value.headers["www-authenticate"] == "Bearer"

    authenticated = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        data=data,
        method="POST",
        headers={
            "Authorization": "Bearer test-secret",
            "Content-Type": "application/json",
            "Origin": "https://chatgpt.com",
        },
    )
    with urllib.request.urlopen(authenticated, timeout=2) as response:
        parsed = json.loads(response.read().decode("utf-8"))

    assert parsed["result"]["serverInfo"]["name"] == "hermes-gpt"


def test_oauth_disabled_by_default(http_server_process):
    port, _proc = http_server_process()

    for path in ["/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server"]:
        with pytest.raises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=2)
        assert error.value.code == 404


def test_oauth_metadata_endpoints_when_enabled(http_server_process):
    port, _proc = http_server_process(extra_env=oauth_test_env())

    protected = http_json(port, "/.well-known/oauth-protected-resource")
    auth_server = http_json(port, "/.well-known/oauth-authorization-server")

    assert protected["authorization_servers"] == ["https://hermes.tail6c8d50.ts.net"]
    assert protected["resource"] == "https://hermes.tail6c8d50.ts.net/mcp"
    assert auth_server["issuer"] == "https://hermes.tail6c8d50.ts.net"
    assert auth_server["authorization_endpoint"] == "https://hermes.tail6c8d50.ts.net/oauth/authorize"
    assert auth_server["token_endpoint"] == "https://hermes.tail6c8d50.ts.net/oauth/token"
    assert auth_server["response_types_supported"] == ["code"]
    assert auth_server["grant_types_supported"] == ["authorization_code"]
    assert "client_secret_post" in auth_server["token_endpoint_auth_methods_supported"]
    assert "client_secret_basic" in auth_server["token_endpoint_auth_methods_supported"]
    assert auth_server["scopes_supported"] == ["hermes"]


def test_oauth_authorize_redirects_with_code_and_preserves_state(http_server_process):
    port, _proc = http_server_process(extra_env=oauth_test_env())

    code = oauth_authorize_code(port, state="preserve-me")

    assert len(code) >= 32


def test_oauth_token_exchanges_valid_code_for_bearer_access_token(http_server_process):
    port, _proc = http_server_process(extra_env=oauth_test_env())
    code = oauth_authorize_code(port)

    token_response = oauth_exchange_code(port, code)

    assert token_response["token_type"] == "Bearer"
    assert token_response["expires_in"] > 0
    assert token_response["scope"] == "hermes"
    assert len(token_response["access_token"]) >= 32


def test_oauth_token_supports_client_secret_basic(http_server_process):
    port, _proc = http_server_process(extra_env=oauth_test_env())
    code = oauth_authorize_code(port)

    token_response = oauth_exchange_code(port, code, include_basic=True)

    assert token_response["token_type"] == "Bearer"
    assert token_response["scope"] == "hermes"


def test_oauth_code_cannot_be_reused(http_server_process):
    port, _proc = http_server_process(extra_env=oauth_test_env())
    code = oauth_authorize_code(port)

    assert oauth_exchange_code(port, code)["token_type"] == "Bearer"
    with pytest.raises(urllib.error.HTTPError) as error:
        oauth_exchange_code(port, code)
    assert error.value.code == 400


def test_oauth_expired_or_invalid_code_fails(monkeypatch):
    clear_gate_envs(monkeypatch)
    for key, value in oauth_test_env().items():
        monkeypatch.setenv(key, value)
    server.OAUTH_AUTH_CODES.clear()
    server.OAUTH_ACCESS_TOKENS.clear()

    code = server.issue_oauth_code(
        client_id="chatgpt-hermes-vps",
        redirect_uri="https://chatgpt.com/aip/g-test/oauth/callback",
        scope="hermes",
    )
    server.OAUTH_AUTH_CODES[code]["expires_at"] = server.current_time() - 1

    with pytest.raises(server.OAuthError):
        server.exchange_oauth_code(
            code=code,
            client_id="chatgpt-hermes-vps",
            redirect_uri="https://chatgpt.com/aip/g-test/oauth/callback",
        )
    with pytest.raises(server.OAuthError):
        server.exchange_oauth_code(
            code="not-a-real-code",
            client_id="chatgpt-hermes-vps",
            redirect_uri="https://chatgpt.com/aip/g-test/oauth/callback",
        )


def test_mcp_returns_401_without_valid_token_when_oauth_enabled(http_server_process):
    port, _proc = http_server_process(extra_env=oauth_test_env())
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "1"},
        },
    }
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "Origin": "https://chatgpt.com"},
    )

    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=2)
    assert error.value.code == 401
    assert error.value.headers["www-authenticate"] == "Bearer"


def test_mcp_initialize_succeeds_with_valid_oauth_bearer_token(http_server_process):
    port, _proc = http_server_process(extra_env=oauth_test_env())
    token = oauth_exchange_code(port, oauth_authorize_code(port))["access_token"]
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "1"},
        },
    }
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Origin": "https://chatgpt.com",
        },
    )

    with urllib.request.urlopen(request, timeout=2) as response:
        parsed = json.loads(response.read().decode("utf-8"))

    assert parsed["result"]["serverInfo"]["name"] == "hermes-gpt"


def test_http_initialize_smoke(http_server_process):
    port, _proc = http_server_process()
    response_text = None
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "1"},
        },
    }
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Origin": "https://chatgpt.com",
        },
    )
    with urllib.request.urlopen(request, timeout=2) as response:
        response_text = response.read().decode("utf-8")

    parsed = json.loads(response_text)
    assert parsed["result"]["serverInfo"]["name"] == "hermes-gpt"
