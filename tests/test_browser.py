"""Browser tests (Phase 3b, 2026-12-04) in headless Chrome, skipped when Chrome or the September replay is missing.
1. A promotion into Patch now (fixture: one invented disagreement added to a saved brief's page data; the saved
   briefs on disk are not touched): "Side with the AI analyst" must put the CVE in Patch now, take today's slot,
   write the outcome on the card, and Undo must restore the plan.
2. Browser storage unavailable (as inside some sandboxes): the page must load without errors and use the 08:00
   settings."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from analyst import console

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / "eval" / "runs" / "sept" / "seq1" / "state"
CHROME = next((c for c in ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", shutil.which("google-chrome"),
                           shutil.which("chromium")) if c and Path(c).exists()), None)
pytestmark = pytest.mark.skipif(not CHROME or not (STATE / "briefs").exists(), reason="needs Chrome and the September replay")


def _page(tmp_path: Path, head: str, probe: str, edit=None) -> str:
    html = console.build(STATE, tmp_path / "c.html", mode="demo", max_briefs=22).read_text()
    if edit:
        m = re.search(r'(<script id="console-data" type="application/json">)(.*?)(</script>)', html, re.S)
        data = edit(json.loads(m.group(2)))
        html = html[:m.start(2)] + json.dumps(data, separators=(",", ":")).replace("<", "\\u003c") + html[m.end(2):]
    wrap = ("<script>const L=[];addEventListener('error',e=>L.push('PAGE ERROR '+e.message));addEventListener('load',()=>setTimeout(async()=>{"
            "const w=t=>new Promise(r=>setTimeout(r,t||120)),q=s=>document.querySelector(s),txt=s=>(q(s)||{textContent:''}).textContent.replace(/\\s+/g,' ').trim();"
            "try{" + probe + "}catch(e){L.push('ERR '+e.message)}document.body.insertAdjacentHTML('beforeend','<pre id=LOG>'+JSON.stringify(L).replace(/</g,'&lt;')+'</pre>')},700))</script>")
    (tmp_path / "p.html").write_text(html.replace("<head>", "<head>" + head, 1).replace("\n</body>", wrap + "\n</body>"))
    out = subprocess.run([CHROME, "--headless=new", "--disable-gpu", f"--user-data-dir={tmp_path / 'prof'}", "--virtual-time-budget=10000",
                          "--dump-dom", (tmp_path / "p.html").as_uri()], capture_output=True, text=True, timeout=180).stdout
    m = re.search(r'<pre id="LOG">([\s\S]*?)</pre>', out)
    assert m, out[-500:]
    return json.loads(m.group(1).replace("&lt;", "<").replace("&amp;", "&"))


def test_promotion_into_patch_now(tmp_path):
    def edit(d):
        b = next(b for b in d["briefs"] if b["brief_id"] == "2026-09-01")
        busy = {x["asset_id"] for x in b["rows"] if x["emergency"]}
        r = next(r for r in b["rows"] if not r["emergency"] and r["asset_id"] not in busy)   # a Watch CVE on another asset
        b["disagreements"] = [{"cve_id": r["cve_id"], "asset": r["asset"], "model_tier": r["tier"], "agent_tier": "PATCH NOW",
                               "direction": "promote", "reasons": ["Fixture for the browser test (invented)."]}]
        return d

    probe = ("const DD=JSON.parse(document.getElementById('console-data').textContent),BI=DD.briefs.findIndex(b=>b.brief_id==='2026-09-01'),CVE=DD.briefs[BI].disagreements[0].cve_id;"
             "const s=q('#brief');s.value=String(BI);s.dispatchEvent(new Event('change'));await w();showTab('decisions');await w();"
             "L.push('before:'+txt('#pn-h')+'|'+txt('#cd-h'));"
             "q('button[data-side=agent]').click();await w(400);"
             "L.push('outcome:'+txt('.dis .outcome'));L.push('after:'+txt('#pn-h')+'|'+txt('#cd-h'));"
             "L.push('inpn:'+txt('#pn').includes(CVE));"
             "q('button[data-undo]').click();await w(400);L.push('undo:'+txt('#pn-h')+'|'+txt('#cd-h')+'|'+!!q('.dis .outcome'));")
    log = _page(tmp_path, "", probe, edit)
    assert not [x for x in log if x.startswith(("PAGE ERROR", "ERR"))], log
    before, outcome, after, inpn, undo = log
    pn = "Urgent, predicted (within your interruptions)"            # Phase 4a vocabulary
    assert before == f"before:{pn}: 1 patch|Beyond today's interruptions: 0 patches"   # 4b fix: own name
    assert outcome.startswith("outcome:Added to your Urgent list, 1 of 4 interruptions used this month")
    assert after == f"after:{pn}: 1 patch|Beyond today's interruptions: 1 patch"          # the model's pick moves to your decision
    assert inpn == "inpn:true"
    assert undo == f"undo:{pn}: 1 patch|Beyond today's interruptions: 0 patches|false"


def test_storage_unavailable_falls_back_to_0800_settings(tmp_path):
    head = ("<script>try{Object.defineProperty(window,'localStorage',{configurable:true,get(){throw new DOMException('blocked','SecurityError')}});}catch(e){}</script>")
    probe = ("showTab('policy');await w();L.push(q('#derived').textContent);"
             "const d=q('#d-n');q('input[name=pmode][value=direct]').click();d.value=7;d.dispatchEvent(new Event('input'));await w();"
             "L.push(txt('#plan-t'));")
    log = _page(tmp_path, head, probe)
    assert not [x for x in log if x.startswith(("PAGE ERROR", "ERR"))], log
    assert log[0].startswith("Interruptions your team can absorb: 4 a month.")                  # the 08:00 settings
    assert "Plan at your capacity: 7 interruptions a month" in log[1]                              # still usable for this visit


def test_exploited_never_waits_on_28_september(tmp_path):
    """Phase 3d: on 28 Sep the exploited items (WordPress, Citrix; Phase 3e adds Chrome from the re-check) go to Patch now outside the limit; the predictive AI
    keeps its own place; the evidence card spans the table."""
    probe = ("const DD=JSON.parse(document.getElementById('console-data').textContent),BI=DD.briefs.findIndex(b=>b.brief_id==='2026-09-28');"
             "const s=q('#brief');s.value=String(BI);s.dispatchEvent(new Event('change'));await w();showTab('decisions');await w();"
             "L.push(txt('#kev-h'));L.push(txt('#pn-h'));L.push(txt('#kev-items'));"
             "const ev=q('#inv button[data-ev]');ev.click();await w();L.push(String(q('tr.evrow .evcard').getBoundingClientRect().width/q('#inv').getBoundingClientRect().width));")
    log = _page(tmp_path, "", probe)
    assert not [x for x in log if x.startswith(("PAGE ERROR", "ERR"))], log
    kev_h, pn_h, kev_items, ratio = log
    # Phase 3e: + Chrome (both CVEs on one asset = one patch), found by the 90-day re-check and still undecided in the replay
    assert kev_h == "Exploited on your systems: 5 exploited flaws, fixed by 3 updates, fix within 7 days"   # Phase 4d: flaws and updates together
    assert pn_h == "Urgent, predicted (within your interruptions): 1 patch"
    assert kev_items.count("Exploited: fix within 7 days. Outside your interruptions budget") == 3 and "WordPress WordPress" not in kev_items
    assert "listed by CISA after it first appeared in the brief of 2026-09-04" in kev_items
    assert float(ratio) > 0.9


def test_capacity_lenses_and_use_button(tmp_path):
    """Phase 4a: each lens shows one recommendation; "Use N" sets the interruptions in place; the target inputs show
    only for "Hit a target"."""
    probe = ("showTab('policy');await w();const R=[];"
             "for(const l of ['cost','risk','target']){q('input[name=lens][value='+l+']').click();await w();R.push(l+'|'+txt('#rec h4')+'|'+q('#lens-target').hidden);}"
             "L.push(...R);q('input[name=lens][value=risk]').click();await w();q('button[data-use]').click();await w();"
             "L.push('d-n='+q('#d-n').value+'|'+txt('#plan-t'));q('#reset').click();await w();L.push('reset='+q('#d-n').value);")
    log = _page(tmp_path, "", probe)
    assert not [x for x in log if x.startswith(("PAGE ERROR", "ERR"))], log
    cost, risk, target, used, reset = log
    # Phase 4a fix: the early-warning floor (default 2) stops the Cost lens at 2
    assert cost.startswith("cost|Lower interruptions to 2: same protection in September, save $3,840 a month, early warning stays on.") and cost.endswith("|true")
    assert risk.startswith("risk|Raise interruptions to 8: 4 more high-risk patches done before the patch cycle in September, for $7,680 a month.")
    assert target.startswith("target|Find 90 h a month to fix exploited ones within 7 days and keep 4 interruptions.") and target.endswith("|false")   # Phase 4e: no catch target
    assert used.startswith("d-n=8|Plan at your capacity: 8 interruptions a month") and reset == "reset=4"


def test_approve_email_per_team_and_move_card(tmp_path):
    """Phase 4b: approving two items on 28 Sep gives one email per team; the approved items appear on the Patch dashboard's
    board (exploited one in the Urgent lane) and a move is kept and written to the audit log."""
    probe = ("const DD=JSON.parse(document.getElementById('console-data').textContent),BI=DD.briefs.findIndex(b=>b.brief_id==='2026-09-28');"
             "const s=q('#brief');s.value=String(BI);s.dispatchEvent(new Event('change'));await w();showTab('decisions');await w();"
             "q('button[data-approve]').click();await w(300);const bs=[...document.querySelectorAll('button[data-approve]')];bs[bs.length-1].click();await w(300);"
             "L.push(String(document.querySelectorAll('#mails tbody tr').length));showTab('plan');await w();"
             "L.push(txt('.klane h3'));const sel=q('select[data-flow]');sel.value='done';sel.dispatchEvent(new Event('change',{bubbles:true}));await w(300);"
             "L.push(q('select[data-flow]').value);L.push(txt('#audit').includes('to Done')+'');")
    log = _page(tmp_path, "", probe)
    assert not [x for x in log if x.startswith(("PAGE ERROR", "ERR"))], log
    assert log == ["2", "Urgent 1", "done", "true"], log
