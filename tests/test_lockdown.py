"""Lockdown of AGENT runs (scheduled task + claude -p replays) and egress of our Python tools.

1. The deny list in agent_run/.claude/settings.json may not be weakened, the allow list may not be widened, and the
   skill copies in agent_run/ must equal the real skills.
2. The tools only call three hard-coded hosts; no URL can come from Claude or CVE text.
"""
import ast
import json
from pathlib import Path

import pytest

from analyst import epss, kev, net, nvd

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "agent_run"
S = json.loads((RUN / ".claude" / "settings.json").read_text())
P = S["permissions"]

MUST_DENY = {"Bash", "WebFetch", "WebSearch", "Write", "Edit", "NotebookEdit", "Agent", "Read(//**/.env)",
             "mcp__claude_ai_Microsoft_365__*", "mcp__claude_ai_Gmail__*", "mcp__claude_ai_Claude_Docs__*",
             "mcp__claude-in-chrome__*", "mcp__computer-use__*", "mcp__Claude_Browser__*", "mcp__remote-devices__*",
             "mcp__outlook__*", "mcp__teams__*", "mcp__sharepoint__*",
             "mcp__claude-artifacts__delete_artifact", "mcp__claude-artifacts__db_write",
             "mcp__claude-artifacts__publish_version", "mcp__claude-artifacts__edit_version",
             "PublishPlugin", "ShareOnboardingGuide", "SendFeedback", "CronCreate", "RemoteTrigger"}
EXACT_ALLOW = {"mcp__analyst__*", "mcp__kev__*", "Skill", "mcp__claude-artifacts__get_artifact",
               "mcp__claude-artifacts__publish_files", "mcp__claude-artifacts__declare_capabilities",
               "mcp__claude-artifacts__db_list"}


# ------------------------------------------------------------------ 1. agent-run settings
def test_deny_list_is_not_weakened():
    missing = MUST_DENY - set(P["deny"])
    assert not missing, f"deny list weakened, missing: {sorted(missing)}"


def test_allow_list_is_exactly_the_agent_tools():
    assert set(P["allow"]) == EXACT_ALLOW
    assert not set(P["allow"]) & set(P["deny"])
    assert not P.get("ask")


def test_permission_mode_and_scope_limits():
    assert P["defaultMode"] == "dontAsk"
    assert P["disableBypassPermissionsMode"] == "disable" and P["disableAutoMode"] == "disable"
    assert P["blockReadsOutsideWorkingDirectories"] is True and P["blockWritesOutsideWorkingDirectories"] is True
    assert all(Path(d).resolve().is_relative_to(ROOT) for d in P["additionalDirectories"])
    assert S["disableClaudeAiConnectors"] is True and S["enableAllProjectMcpServers"] is False
    assert set(S["enabledMcpjsonServers"]) == {"analyst", "kev"}


def test_sandbox_settings():
    sb = S["sandbox"]
    assert sb["enabled"] and sb["failIfUnavailable"] and sb["allowUnsandboxedCommands"] is False
    assert sorted(sb["network"]["allowedDomains"]) == ["api.first.org", "services.nvd.nist.gov", "www.cisa.gov"]
    assert all(Path(p).resolve().is_relative_to(ROOT) for p in sb["filesystem"]["allowWrite"] + sb["filesystem"]["allowRead"])


def test_agent_run_mcp_servers_are_only_ours():
    m = json.loads((RUN / ".mcp.json").read_text())["mcpServers"]
    assert set(m) == {"analyst", "kev"}
    assert all(Path(c["args"][0]).resolve().is_relative_to(ROOT) for c in m.values())


def test_skill_copies_are_identical():
    for s in ("morning-brief", "ciso-questions"):
        a = (ROOT / ".claude" / "skills" / s / "SKILL.md").read_text()
        b = (RUN / ".claude" / "skills" / s / "SKILL.md").read_text()
        assert a == b, f"{s}: agent_run copy is stale, run scripts/build_agent_run.py"


def test_replay_uses_the_lockdown():
    src = (ROOT / "eval" / "replay.py").read_text()
    for x in ('"--settings"', '"--setting-sources", "project,local"', '"--permission-mode", "dontAsk"',
              '"--strict-mcp-config"', "cwd=RUN_DIR"):
        assert x in src
    from eval import replay  # noqa: F401  (import check only)


def test_dev_project_has_no_lockdown_settings():
    """The development chat must stay usable: no project-wide settings.json in Project2/.claude."""
    assert not (ROOT / ".claude" / "settings.json").exists()


# ------------------------------------------------------------------ 2. hard-coded hosts
def test_the_three_hard_coded_urls_pass():
    for u in (nvd.NVD_URL, kev.KEV_URL, epss.URL):
        net.check_url(u)


@pytest.mark.parametrize("url", [
    "https://evil.example/rest/json/cves/2.0", "http://services.nvd.nist.gov/rest/json/cves/2.0",
    "https://services.nvd.nist.gov.evil.example/rest/json/cves/2.0", "https://services.nvd.nist.gov/other",
    "https://user@services.nvd.nist.gov/rest/json/cves/2.0", "https://services.nvd.nist.gov:8443/rest/json/cves/2.0",
    "https://api.first.org/data/v1/epss?cve=x&next=https://evil.example", "file:///etc/passwd",
    "https://www.exploit-db.com/exploits/1",
])
def test_other_urls_are_refused_before_any_request(url, monkeypatch):
    monkeypatch.setattr(net, "session", lambda: pytest.fail("a request was attempted"))
    with pytest.raises(net.EgressError):
        net.get_json(url)


def _get_json_calls():
    for f in sorted((ROOT / "analyst").glob("*.py")) + [ROOT / "mcp_server" / "server.py"]:
        tree = ast.parse(f.read_text())
        consts = {t.id: n.value.value for n in tree.body if isinstance(n, ast.Assign)
                  for t in n.targets if isinstance(t, ast.Name) and isinstance(n.value, ast.Constant)}
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get_json":
                yield f.name, n.args[0], consts


def test_every_fetch_uses_a_module_constant_url():
    calls = list(_get_json_calls())
    assert len(calls) == 3
    for fname, arg, consts in calls:
        assert isinstance(arg, ast.Name) and arg.id in consts, f"{fname}: get_json URL is not a module constant"
        net.check_url(consts[arg.id])


def test_only_net_py_does_http():
    for f in list((ROOT / "analyst").glob("*.py")) + [ROOT / "mcp_server" / "server.py"]:
        if f.name == "net.py":
            continue
        tree = ast.parse(f.read_text())
        mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        mods |= {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        assert not mods & {"requests", "httpx", "socket", "http", "aiohttp", "urllib3"}, f.name
        src = f.read_text()
        assert "urlopen" not in src and "urllib.request" not in src, f.name


def test_redirects_are_not_followed(monkeypatch):
    seen = {}

    class R:
        status_code = 301
    monkeypatch.setattr(net.config, "offline", lambda: False)
    monkeypatch.setattr(net, "session", lambda: type("S", (), {"get": lambda self, *a, **k: seen.update(k) or R()})())
    with pytest.raises(RuntimeError, match="HTTP 301"):
        net.get_json(kev.KEV_URL, tries=1)
    assert seen["allow_redirects"] is False


def test_kev_server_fetches_only_its_constant():
    """test_mcp/kev_server.py (the second MCP server agent runs may use) builds its request only from KEV_URL."""
    src = (ROOT / "test_mcp" / "kev_server.py").read_text()
    tree = ast.parse(src)
    reqs = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "Request"]
    assert reqs and all(isinstance(r.args[0], ast.Name) and r.args[0].id == "KEV_URL" for r in reqs)
    assert 'KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"' in src
