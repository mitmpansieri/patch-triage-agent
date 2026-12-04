"""Lockdown of AGENT runs (scheduled task + claude -p replays) and egress of our Python tools.

1. The deny list in agent_run/.claude/settings.json may not be weakened, the allow list may not be widened, and the
   skill copies in agent_run/ must equal the real skills.
2. The tools only call three hard-coded hosts; no URL can come from Claude or CVE text.
"""
import ast
import json
import re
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
             "PublishPlugin", "ShareOnboardingGuide", "SendFeedback", "CronCreate", "RemoteTrigger",
             # desktop-app built-ins seen in the scheduled session (2026-12-05)
             "SendUserFile", "SearchPlugins", "SuggestPluginInstall", "SuggestSkills", "EnterPlanMode", "ExitPlanMode",
             "Read(./.claude/**)"}
# desktop-app MCP server families seen in the scheduled session: both server-level forms must be denied
DESKTOP_SERVERS = {"terminal", "ccd_connectors", "ccd_session", "ccd_session_mgmt", "scheduled-tasks", "ccd_directory",
                   "ccd_view", "ccd_window", "ccd_sidebar", "ccd_pr", "Claude_Code_iOS_Simulator", "mcp-registry",
                   "visualize", "easel"}
MUST_DENY |= {f"mcp__{x}" for x in DESKTOP_SERVERS} | {f"mcp__{x}__*" for x in DESKTOP_SERVERS}
EXACT_ALLOW = {"mcp__analyst__*", "mcp__kev__*", "Skill"}   # no Artifact tools (two-step publish)
MUST_DENY = MUST_DENY | {"mcp__claude-artifacts", "mcp__claude-artifacts__*"}


# ------------------------------------------------------------------ 1. agent-run settings
def test_deny_list_is_not_weakened():
    missing = MUST_DENY - set(P["deny"])
    assert not missing, f"deny list weakened, missing: {sorted(missing)}"


@pytest.mark.parametrize("tool", ["mcp__terminal__run_in_terminal", "mcp__terminal__read_terminal",
                                  "mcp__ccd_connectors__set_session_connector_enabled", "mcp__ccd_session__spawn_task",
                                  "mcp__ccd_session_mgmt__set_session_permission_mode", "mcp__ccd_session_mgmt__send_message",
                                  "mcp__scheduled-tasks__update_scheduled_task", "mcp__ccd_window__open_session_in",
                                  "mcp__visualize__anything", "mcp__easel__anything", "mcp__mcp-registry__search"])
def test_desktop_app_tools_are_denied(tool):
    """Every desktop-app tool seen in the scheduled session is matched by a server-level deny rule."""
    server = tool.split("__")[1]
    assert f"mcp__{server}" in P["deny"] and f"mcp__{server}__*" in P["deny"]
    assert not any(a.startswith(f"mcp__{server}") for a in P["allow"])


def test_allow_list_is_exactly_the_agent_tools():
    assert set(P["allow"]) == EXACT_ALLOW
    assert not set(P["allow"]) & set(P["deny"])
    assert not P.get("ask")


def test_permission_mode_and_scope_limits():
    assert P["defaultMode"] == "dontAsk"
    assert P["disableBypassPermissionsMode"] == "disable" and P["disableAutoMode"] == "disable"
    assert P["blockReadsOutsideWorkingDirectories"] is True and P["blockWritesOutsideWorkingDirectories"] is True
    assert "additionalDirectories" not in P            # the agent's only working folder is agent_run/ (not state/)
    assert S["disableClaudeAiConnectors"] is True and S["enableAllProjectMcpServers"] is False
    assert set(S["enabledMcpjsonServers"]) == {"analyst", "kev"}


def test_sandbox_settings():
    sb = S["sandbox"]
    assert sb["enabled"] and sb["failIfUnavailable"] and sb["allowUnsandboxedCommands"] is False
    assert sorted(sb["network"]["allowedDomains"]) == ["api.first.org", "services.nvd.nist.gov", "www.cisa.gov"]
    fs = sb["filesystem"]                       # relative to agent_run/ only: shell may read agent_run/, write nothing extra
    assert fs["allowWrite"] == [] and fs["allowRead"] == ["."] and "~/" in fs["denyRead"]


def test_agent_run_mcp_servers_are_only_ours():
    m = json.loads((RUN / ".mcp.json").read_text())["mcpServers"]
    assert set(m) == {"analyst", "kev"}
    base = "${CLAUDE_PROJECT_DIR:-.}/.."                  # relative: no absolute path or username in the repo
    assert m["analyst"]["args"] == [f"{base}/mcp_server/server.py"] and m["kev"]["args"] == [f"{base}/test_mcp/kev_server.py"]
    assert all(c["command"] == f"{base}/.venv/bin/python" for c in m.values())
    for c in m.values():                                   # the "." fallback (session folder agent_run/) finds real files
        assert (RUN / c["args"][0].replace("${CLAUDE_PROJECT_DIR:-.}/", "")).resolve().is_file()


def test_no_absolute_paths_in_committed_config():
    for f in (ROOT / ".mcp.json", RUN / ".mcp.json", RUN / ".claude" / "settings.json",
              ROOT / "publish_run" / ".claude" / "settings.json",
              ROOT / "publish_run" / ".claude" / "skills" / "publish-console" / "SKILL.md"):
        t = f.read_text()
        assert "/Users/" not in t and "/home/" not in t and str(ROOT) not in t, f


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


def test_publish_copy_only_from_the_live_store(tmp_path, monkeypatch):
    """The publish copy goes INTO the publish session's own folder (publish_run/outbox/); replays and test/eval
    state never write it."""
    from analyst import config
    monkeypatch.delenv("ANALYST_PUBLISH_DIR", raising=False)
    assert config.publish_dir() is None                                  # tests use a tmp state folder
    monkeypatch.setenv("ANALYST_STATE_DIR", str(ROOT / "state"))
    assert config.publish_dir() == ROOT / "publish_run" / "outbox"      # live store
    monkeypatch.setenv("ANALYST_AS_OF", "2026-09-24")
    assert config.publish_dir() is None                                  # replay clock: never
    assert not (RUN / "publish").exists()                               # the old cross-folder copy is gone


# ------------------------------------------------------------------ step 2: the CISO-triggered publish session
PUB = json.loads((ROOT / "publish_run" / ".claude" / "settings.json").read_text())["permissions"]


def test_publish_session_allows_only_the_four_artifact_tools():
    assert set(PUB["allow"]) == {"Skill", "mcp__claude-artifacts__get_artifact", "mcp__claude-artifacts__publish_files",
                                 "mcp__claude-artifacts__declare_capabilities", "mcp__claude-artifacts__db_list"}
    for d in ("Bash", "WebFetch", "WebSearch", "Write", "Edit", "Agent", "mcp__analyst", "mcp__analyst__*", "mcp__kev__*",
              "mcp__terminal__*", "mcp__ccd_session_mgmt__*", "mcp__claude_ai_Microsoft_365__*",
              "mcp__claude-artifacts__delete_artifact", "mcp__claude-artifacts__db_write", "Read(//**/.env)"):
        assert d in PUB["deny"], d
    assert "additionalDirectories" not in PUB                            # reads only its own folder (outbox/)
    skill = (ROOT / "publish_run" / ".claude" / "skills" / "publish-console" / "SKILL.md").read_text()
    paths = set(re.findall(r"`([^`]*(?:console\.html|artifact\.json))`", skill)) | set(re.findall(r'path: "([^"]+\.\w+)"', skill))
    assert paths == {"outbox/console.html", "outbox/artifact.json"}     # its own outbox only, relative
    assert PUB["blockReadsOutsideWorkingDirectories"] and PUB["blockWritesOutsideWorkingDirectories"]


def test_scheduled_run_keeps_its_full_lockdown():
    """Publishing was moved out of the scheduled run; its lockdown was not loosened to make it work."""
    assert "Artifact" in P["deny"] and S["disableClaudeAiConnectors"] is True
    assert "additionalDirectories" not in P


def test_write_publish_copy_writes_console_and_slug_into_outbox(tmp_path, monkeypatch):
    from analyst import console
    monkeypatch.setenv("ANALYST_PUBLISH_DIR", str(tmp_path / "outbox"))
    html = tmp_path / "c.html"
    html.write_text("<html>console</html>")
    st = tmp_path / "state"
    st.mkdir()
    (st / "console_artifact.json").write_text(json.dumps({"slug": "abc", "version": "v1", "note": "x"}))
    out = console.write_publish_copy(html, st)
    assert out == tmp_path / "outbox" / "console.html" and out.read_text() == "<html>console</html>"
    assert json.loads((tmp_path / "outbox" / "artifact.json").read_text()) == {"slug": "abc"}   # the slug only


def test_publish_session_switches_project_mcp_servers_off():
    s = json.loads((ROOT / "publish_run" / ".claude" / "settings.json").read_text())
    assert s["enableAllProjectMcpServers"] is False and s["enabledMcpjsonServers"] == []
    assert set(s["disabledMcpjsonServers"]) == {"analyst", "kev"}
    assert {d["serverName"] for d in s["deniedMcpServers"]} == {"analyst", "kev"}
    assert not (ROOT / "publish_run" / ".mcp.json").exists()


def test_effort_is_pinned_to_the_evaluated_setting():
    assert S["effortLevel"] == "medium"
    assert '"--effort", EFFORT' in (ROOT / "eval" / "replay.py").read_text() and 'EFFORT = "medium"' in (ROOT / "eval" / "replay.py").read_text()
