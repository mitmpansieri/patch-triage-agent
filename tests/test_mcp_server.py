"""End-to-end over MCP: start the real server (stdio) in replay mode for 2026-09-15 08:00 New York, offline,
with a temporary state folder, and call tools the way Claude Code does."""
import asyncio
import json
import os
import sys
from pathlib import Path

import pytest
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

ROOT = Path(__file__).resolve().parents[1]
NEED = [ROOT / "data" / "cache" / "nvd" / f"day_2026091{d}.json.gz" for d in (4, 5)]
pytestmark = pytest.mark.skipif(not all(p.exists() for p in NEED), reason="cached NVD days 14-15 Sep missing")


def run(calls, tmp_path):
    env = {**os.environ, "ANALYST_AS_OF": "2026-09-15", "ANALYST_OFFLINE": "1",
           "ANALYST_STATE_DIR": str(tmp_path / "state")}
    env.pop("ANALYST_CACHE_DIR", None)
    params = StdioServerParameters(command=sys.executable, args=[str(ROOT / "mcp_server" / "server.py")], env=env)

    async def go():
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as s:
                await s.initialize()
                names = [t.name for t in (await s.list_tools()).tools]
                out = {"_tools": names}
                for name, args in calls:
                    res = await s.call_tool(name, args)
                    out[name if name not in out else name + "_2"] = res.structured_content or json.loads(res.content[0].text)
                return out
    return asyncio.run(go())


def test_morning_flow_over_mcp(tmp_path):
    out = run([("fetch_new_cves", {}),
               ("fetch_new_cves", {"as_of": "2026-12-03"}),                   # later than the replay clock
               ("match_assets", {}),
               ("score_cves", {"scope": "shortlist", "explain_top": 2, "limit": 5}),
               ("score_cves", {"scope": "shortlist", "explain_top": 0, "tier": "monitor", "limit": 3}),
               ("kev_status", {"cve_id": "CVE-2024-3400"}),
               ("save_ticket", {"cve_id": "CVE-2099-0001", "asset_id": "A01", "summary": "x", "evidence": ["y"]}),
               ("match_assets", {"vendor": "Fortinet, Inc.", "product": "FortiOS 7.4"})], tmp_path)
    assert len(out["_tools"]) == 15
    f = out["fetch_new_cves"]
    assert f["count"] == 726 and f["window"] == {"since": "2026-09-14T12:00:00+00:00", "until": "2026-09-15T12:00:00+00:00"}
    assert "replay clock" in " ".join(out["fetch_new_cves_2"]["notes"])     # clamped, not leaked
    assert out["fetch_new_cves_2"]["count"] == 726
    assert out["match_assets"]["counts"]["matched"] == 255
    sl = out["score_cves"]
    sec = {**sl["sections"]["patches"], **{k: v for k, v in sl["sections"]["cves"].items() if k in ("watch", "monitor")}}
    assert sl["budget"]["today_limit"] == 1 and sum(sl["sections"]["cves"].values()) == 255
    # 15 Sep: no matched CVE reaches Project 1's PATCH NOW percentile (95.77) -> no emergency patch today
    assert sec["patch_now"] == sec["ciso_decision"] == sec["next_cycle"] == 0
    assert sl["shortlist"][0]["tier_label"] == "Watch" and sl["shortlist"][0]["reasons"]
    assert sl["next_cycle_date"] == "2026-09-19"
    mon = out["score_cves_2"]
    assert mon["of"] == sec["monitor"] and {r["tier"] for r in mon["shortlist"]} == {"MONITOR"}
    assert out["kev_status"]["in_kev"] is True and out["kev_status"]["date_added"] == "2024-04-12"
    assert "not returned by any tool" in out["save_ticket"]["error"]
    assert out["match_assets_2"]["asset_id"] == "A01"
