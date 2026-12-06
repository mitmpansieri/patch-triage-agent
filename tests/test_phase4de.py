"""Phase 4d/4e (2026-12-05): polish from the live CISO walk-through. Pure page functions run in node exactly as shipped;
the browser tests run the real page (September replay, saved data; the agent was not run) in headless Chrome."""
import json
import re
from pathlib import Path

from analyst import console
from tests.test_browser import _page
from tests.test_decisions_tab import js, node

ROOT = Path(__file__).resolve().parents[1]
T = console.TEMPLATE.read_text()
HTML = (ROOT / "docs" / "index.html").read_text()
D = json.loads(re.search(r'<script id="console-data" type="application/json">(.*?)</script>', HTML, re.S).group(1))
SEL = "const DD=JSON.parse(document.getElementById('console-data').textContent);" \
      "const pick=async id=>{const s=q('#brief');s.value=String(DD.briefs.findIndex(b=>b.brief_id===id));s.dispatchEvent(new Event('change'));await w();};"
OK = lambda log: not [x for x in log if str(x).startswith(("PAGE ERROR", "ERR"))]


# ---------- pure functions ----------
@node
def test_overdue_and_patch_by_in_action_lines():
    k = {"kind": "kev", "asset": "Google Chrome", "vendor": "Google", "team": "Endpoint", "due": "2026-09-18", "kevCount": 1,
         "cves": [{"cve_id": "CVE-9", "cvss": 8.8}], "vendorKev": {"kev_entries": 0, "ransomware_known": 0}}
    assert js("overdueDays('2026-09-18', '2026-09-30')") == 12 and js("overdueDays('2026-09-30', '2026-09-30')") == 0
    assert js("actionLine(DATA, '2026-09-30')", k).startswith("Patch Google Chrome, overdue 12 days: Endpoint team.")
    assert js("actionLine(DATA, '2026-09-18')", k).startswith("Patch Google Chrome today: Endpoint team.")
    line = js("actionLine(DATA, '2026-09-10')", k)
    assert line.startswith("Patch Google Chrome by 18 Sep: Endpoint team.") and "today" not in line   # never "today" and "due" together


@node
def test_cycle_date_matches_every_saved_brief():
    for b in D["briefs"]:
        s, c = b["settings"], b["capacity"]
        if not c.get("next_cycle_date") or not s.get("patch_cycle"):
            continue
        pc = s["patch_cycle"]
        assert js(f"cycleDate('{b['brief_id']}', {pc['week_of_month']}, {json.dumps(pc['weekday'])})") == c["next_cycle_date"], b["brief_id"]


@node
def test_plain_ticket_why_and_saw():
    s = ("DRAFT – urgent patch for Red Hat Enterprise Linux (A28): apply the Red Hat update fixing CVE-2026-102556. "
         "Model Urgent at 96.47 percentile; same vendor update also fixes the related CVEs. For human approval.")      # a saved summary's shape
    p = js("plainTicket(DATA)", s)
    assert "DRAFT" not in p and "human approval" not in p and "percentile" not in p
    assert p.startswith("Urgent patch for Red Hat") and "in the top 4% most likely to be exploited" in p
    assert js("[topPct(96.2), topPct(99.7)]") == [4, 1]
    w = js("plainWhy(DATA)", {"reasons": ["weakness CWE-78 raises risk", "CVSS score 9.8 raises risk", "privileges required: none raises risk"]})
    assert w == "OS command-injection flaw · Vendor rates it critical (9.8) · no login needed"
    saw = js("sawLine(DATA)", ["Demote: CVE details: the product named is a plugin, not the declared WordPress core."])
    assert saw and not saw["text"].startswith(("Demote", "CVE details"))
    assert js("sawLine([])") is None


@node
def test_ways_to_find_hours():
    o = "{shortH: 58, tN: 4, hm: 70, tRH: 210, hrs: 16, rate: 120, patches: 6, salary: 150000, autoPct: 20, toolUsd: 500}"
    ways = js(f"waysToFind({o})")
    assert [w["key"] for w in ways] == ["hire", "hours", "cycle", "auto"]
    hire, hours, cycle, auto = ways
    assert hire["n"] == 1 and hire["usd"] == 12500 and hire["perHour"] == 72 and hours["n"] == 15   # 150,000 / 2,080 h = $72/h before overhead and hours["usd"] == 15 * 4 * 120
    assert cycle["hours"] == 58 and cycle["covers"] and cycle["to"] == 152 and auto["hours"] == 19.2 and not auto["covers"]
    assert js(f"waysToFind(Object.assign({o}, {{shortH: 0}})).length") == 0


@node
def test_vs_average_column():
    assert js("xTimes(4.83)") == "4.8" and js("xTimes(2.08)") == "2" and js("xTimes(12.4)") == "12.4"


def test_template_wording():
    for s in ("Needs a human check", "What the AI analyst saw:", "AI analyst suggests:", "Monthly patch cycle",
              "The monthly window when routine vendor updates are applied together.", "No decisions were recorded in the replay, so earlier items stay open.",
              "Asset changes apply from the next morning brief.", "Top left is best", "What the AI analyst adds", "Copy all "):
        assert s in T, s
    assert "Salary estimate per engineer a year, before overhead" in T and "loaded rate" in T          # Phase 4f
    for gone in ("Open in mail app", "No draft ticket", "Agrees with the tier", "Already exploited</h", "Planned maintenance"):
        assert gone not in T, gone


# ---------- browser ----------
def test_consistent_counts_overdue_and_calm_banner_on_30_september(tmp_path):
    probe = (SEL + "await pick('2026-09-30');showTab('today');await w();L.push(txt('#news'));L.push(txt('#kev-banner'));L.push(!!q('#kev-banner .calm')&&!q('#kev-banner .hot,#kev-banner .crit')?'calm':'');"
             "const t=[...document.querySelectorAll('#figs a')].find(a=>a.textContent.includes('Exploited'));L.push(txt('#figs a:first-child')&&t.textContent.replace(/\\s+/g,' ').trim());"
             "L.push(txt('#acts'));L.push(!!q('#acts-i button.info'));showTab('decisions');await w();L.push(txt('#kev-h'));L.push(txt('#kev-items'));")
    log = _page(tmp_path, "", probe)
    assert OK(log), log
    news, banner, cls, tile, acts, info, kev_h, kev_items = log
    assert "6 exploited flaws, fixed by 4 updates" in news and "6 exploited flaws, fixed by 4 updates" in kev_h
    assert "6" in tile and "fixed by 4 updates" in tile
    assert "calm" in cls and "6 exploited" in banner
    assert "overdue 12 days" in acts and "overdue 2 days" in acts and "by 7 Oct" in acts and info
    assert "Overdue 12 days" in kev_items and "Ticket T-2026-09-30-" in kev_items and "Ticket included in the CSV." not in kev_items
    for dup in ("WordPress WordPress", "Linux Linux", "Chrome Chrome", "Citrix Citrix"):
        assert dup not in news + acts + kev_items, dup


def test_company_name_applies_page_wide(tmp_path):
    probe = (SEL + "await pick('2026-09-30');showTab('company');await w();const i=q('#co-gen input[data-f=company]');i.value='Lakemont Clinic';i.dispatchEvent(new Event('input',{bubbles:true}));await w(600);"
             "L.push(txt('#company'));showTab('decisions');await w();q('button[data-approve]').click();await w(400);"
             "L.push((q('#mails pre.mail')||{textContent:''}).textContent);showTab('plan');await w();q('#br-show').click();await w(300);L.push(txt('#br-prev'));L.push(txt('#co-apply'));")
    log = _page(tmp_path, "", probe)
    assert OK(log), log
    header, email, report, note = log
    assert header == "Lakemont Clinic"
    assert "Lakemont Clinic" in email
    assert "Lakemont Clinic" in report
    assert "Asset changes apply from the next morning brief." in note


def test_more_details_never_disagree_with_the_headline(tmp_path):
    probe = ("showTab('impact');await w(300);q('#im-more').open=true;await w();"
             "for(const s of ['#im-k1 .v','#im-k2 .v','#im-k3 .v','#im-sec','#im-cost','#im-rep','#im-row','#im-more'])L.push(txt(s));")
    log = _page(tmp_path, "", probe)
    assert OK(log), log
    k1, k2, k3, sec, cost, rep, row, more = log
    caught = re.match(r"(\d+)\s*of\s*(\d+)", k1)
    assert caught and sec.startswith(f"{caught.group(1)} of {caught.group(2)}")
    days = re.match(r"(\d+)\s*days?", k2).group(1)
    assert f"Median time from CISA listing to our fix order: {days} day" in sec and f"{days} day" in row
    usd = re.match(r"(\$[\d,]+)", k3).group(1)
    assert f"({usd} saved)" in cost
    if caught.group(1) == caught.group(2):
        assert re.search(r"left unflagged\s*0(?!\d)", rep), rep
    for stale in ("2 left unflagged", "12 days", "your 3 interruptions"):
        assert stale not in more, stale


def test_evidence_opens_inline_without_tab_change_or_scroll_jump(tmp_path):
    probe = (SEL + "await pick('2026-09-30');showTab('today');await w();const b=q('#t-rank button[data-ev]');b.scrollIntoView({block:'center'});await w();"
             "const t0=b.getBoundingClientRect().top,c=b.dataset.ev,s=b.dataset.evs;b.click();await w();"
             "const b2=document.querySelector('button[data-ev=\"'+c+'\"][data-evs=\"'+s+'\"]');"
             "L.push(Math.abs(b2.getBoundingClientRect().top-t0));L.push([...document.querySelectorAll('[role=tabpanel][id^=panel-]')].filter(p=>!p.hidden).map(p=>p.id).join());"
             "L.push(b2.closest('tr').nextElementSibling.className);")
    log = _page(tmp_path, "", probe)
    assert OK(log), log
    jump, panels, nxt = log
    assert jump < 2 and panels == "panel-today" and "evrow" in nxt


def test_feed_never_shows_later_briefs(tmp_path):
    probe = (SEL + "await pick('2026-09-15');showTab('explorer');q('#pa-t-feed').click();await w();q('input[name=pf-scope][value=month]').click();await w();"
             "const f=feedRows();L.push(Math.max(...f.rows.map(r=>r._bid).map(x=>Date.parse(x))));L.push(f.rows.length);L.push(f.ids[f.ids.length-1]);")
    log = _page(tmp_path, "", probe)
    assert OK(log), log
    latest, n, last_id = log
    assert n > 0 and latest <= 1789430400000 and last_id == "2026-09-15"          # 2026-09-15T00:00Z


def test_drag_and_drop_moves_a_card_and_writes_audit(tmp_path):
    probe = (SEL + "await pick('2026-09-30');showTab('decisions');await w();q('button[data-approve]').click();await w(400);showTab('plan');await w();"
             "const card=q('.kcard[data-card]'),dt=new DataTransfer();L.push(card.closest('.kcol').dataset.col);card.dispatchEvent(new DragEvent('dragstart',{bubbles:true,dataTransfer:dt}));"
             "const col=q('.kcol[data-col=prog]');col.dispatchEvent(new DragEvent('dragover',{bubbles:true,cancelable:true,dataTransfer:dt}));col.dispatchEvent(new DragEvent('drop',{bubbles:true,cancelable:true,dataTransfer:dt}));await w(400);"
             "const k=card.dataset.card,c2=q('.kcard[data-card=\"'+k+'\"]');L.push(c2.closest('.kcol').dataset.col);L.push(!!q('select[data-move]')||!!q('.kcard select'));"
             "showTab('decisions');await w();L.push(txt('#audit'));")
    log = _page(tmp_path, "", probe)
    assert OK(log), log
    before, after, has_select, audit = log
    assert before != "prog" and after == "prog" and has_select and "to In progress" in audit


def test_emails_have_copy_buttons_only(tmp_path):
    probe = (SEL + "await pick('2026-09-30');showTab('decisions');await w();for(const b of [...document.querySelectorAll('button[data-approve]')].slice(0,3)){b.click();await w(300);}"
             "L.push([...document.querySelectorAll('#send button:not(.info),#send a.btn')].map(b=>b.textContent.trim()).join('|'));")
    log = _page(tmp_path, "", probe)
    assert OK(log), log
    labels = log[0].split("|")
    assert labels and set(labels) <= {"Copy To", "Copy Cc", "Copy subject", "Copy body"} | {x for x in labels if x.startswith("Copy all")}, labels
    assert "Copy body" in labels and "Copy To" in labels


def test_phone_ranking_keeps_vs_average_and_its_info_together(tmp_path):
    """Phase 4f: at 375px the stacked ranking cells keep "4.8× more likely" and its ⓘ together (one short group)."""
    import subprocess
    from tests.test_browser import CHROME, STATE
    console.build(STATE, tmp_path / "c.html", mode="demo", max_briefs=22)
    (tmp_path / "w.html").write_text(
        '<!DOCTYPE html><html><body><iframe id="f" src="c.html" style="width:375px;height:900px;border:0"></iframe><script>'
        "const f=document.getElementById('f');f.onload=()=>setTimeout(()=>{const d=f.contentDocument,L=[];"
        "for(const sel of ['td[data-l=\\'vs average\\']','td[data-l=Tier]']){const s=d.querySelector('#t-rank '+sel+' .keep'),r=s.getBoundingClientRect(),"
        "k=[...s.children].pop().getBoundingClientRect();L.push([Math.round(r.width),Math.round(k.right-r.left),Math.round(Math.abs(k.top-r.top)),"
        "Math.round(s.closest('td').getBoundingClientRect().width)]);}"
        "document.body.insertAdjacentHTML('beforeend','<pre id=LOG>'+JSON.stringify(L)+'</pre>')},1200);</script></body></html>")
    out = subprocess.run([CHROME, "--headless=new", "--disable-gpu", f"--user-data-dir={tmp_path / 'prof'}", "--allow-file-access-from-files",
                          "--virtual-time-budget=8000", "--dump-dom", (tmp_path / "w.html").as_uri()], capture_output=True, text=True, timeout=180).stdout
    m = re.search(r'<pre id="LOG">([\s\S]*?)</pre>', out)
    assert m, out[-400:]
    for width, last_right, dy, cell in json.loads(m.group(1)):
        assert cell > 300 and width < 170 and last_right <= width + 1 and dy < 12      # the ⓘ / swatch sits next to its text, not across the row


# ---------- Phase 4g ----------
@node
def test_email_fields_have_no_labels():
    e = {"to": ["a@example.org", "b@example.org"], "cc": ["ciso@example.org"], "subject": "Patch decisions", "body": "Hello"}
    assert js("emailFields(DATA)", e) == {"to": "a@example.org, b@example.org", "cc": "ciso@example.org", "subject": "Patch decisions", "body": "Hello"}
    assert js("emailFields({to: [], cc: [], subject: 's', body: 'b'})")["to"] == ""


@node
def test_overdue_wording_and_ticket_numbers_in_the_email():
    assert js("dueWords('2026-09-18', '2026-09-30')") == "Overdue since 18 Sep, patch now"
    assert js("dueWords('2026-10-07', '2026-09-30')") == "Due: 2026-10-07"
    assert js("overdueLabel('Exploited, patch by 2026-09-18: Google Chrome (A14)', '2026-09-30')") == "Exploited, overdue since 18 Sep, patch now: Google Chrome (A14)"
    assert js("overdueLabel('Exploited, patch by 2026-10-07: Apple (A26)', '2026-09-30')") == "Exploited, patch by 2026-10-07: Apple (A26)"
    its = [{"kind": "kev", "ticket_id": None}, {"kind": "patch", "ticket_id": "T-2026-09-30-02"}, {"kind": "disagreement"}, {"kind": "patch"}]
    out = js("numberTickets(DATA, [{ticket_id: 'T-2026-09-30-01'}, {ticket_id: 'T-2026-09-30-02'}], '2026-09-30')", its)
    assert [i.get("ticket_id") for i in out] == ["T-2026-09-30-03", "T-2026-09-30-02", None, "T-2026-09-30-04"]
    items = [{"key": "k", "kind": "kev", "label": "Exploited, patch by 2026-09-18: Google Chrome (A14)", "team": "Endpoint", "decision": "approved",
              "due": "2026-09-18", "ticket_id": "T-2026-09-30-03", "cves": ["CVE-1"]}]
    body = js("compileEmail({items: DATA, team: [], by: 'CISO', brief_id: '2026-09-30', company: 'X'}).body", items)
    assert "Overdue since 18 Sep, patch now" in body and "patch by 2026-09-18" not in body and "Due: 2026-09-18" not in body
    assert "Ticket: T-2026-09-30-03" in body


def test_copy_buttons_copy_one_field_each_and_overdue_items_have_tickets(tmp_path):
    probe = (SEL + "const C=[];navigator.clipboard.writeText=t=>{C.push(t);return Promise.resolve();};"
             "await pick('2026-09-30');showTab('decisions');await w();"
             "for(const b of [...document.querySelectorAll('#kev-items button[data-approve]')]){b.click();await w(300);}"
             "const card=[...document.querySelectorAll('#mails .mcard')].find(c=>c.textContent.includes('Endpoint'));"
             "for(const f of ['to','cc','subject','body']){card.querySelector('button[data-field='+f+']').click();await w(150);}"
             "L.push(...C);L.push(card.textContent.replace(/\\s+/g,' '));L.push(txt('#kev-items'));")
    log = _page(tmp_path, "", probe)
    assert OK(log), log
    to, cc, subject, body, card, kev = log
    assert "@" in to and not to.startswith("To") and "\n" not in to and to in card               # address only, shown next to its button
    assert "@" in cc and not cc.startswith("Cc") and cc in card
    assert subject.startswith("Patch decisions for Endpoint") and "\n" not in subject
    assert body.startswith("Hello,") and "Subject:" not in body and "To:" not in body
    assert "Overdue since 18 Sep, patch now" in body and "patch by 2026-09-18" not in body       # Chrome, due 18 Sep, shown 30 Sep
    chrome = body[body.index("Google Chrome"):][:400]
    assert "Ticket: T-2026-09-30-" in chrome                                                       # Chrome now has a ticket like iOS
    assert kev.count("Ticket T-2026-09-30-") >= 4                                                  # every exploited item, page or AI-numbered


def test_kev_check_comparison_is_counterbalanced_everywhere(tmp_path):
    probe = ("showTab('impact');await w(300);q('#im-more').open=true;await w();"
             "for(const s of ['#im-bars','#im-row','#im-cost','#im-plan']){const el=q(s);const k=el.querySelector('.kbal');"
             "L.push(s+'|'+(k?k.textContent.replace(/\\s+/g,' '):'')+'|'+(k&&k.querySelector('button.info')?k.querySelector('button.info').dataset.info:''));}"
             "q('input[name=im-scope][value=cap]').click();await w();L.push(!!q('#im-bars .kbal')+'');")
    log = _page(tmp_path, "", probe)
    assert OK(log), log
    for row in log[:4]:
        where, short, more = row.split("|")
        assert short.startswith("September only. A KEV check only reacts once a flaw is already exploited, so it can't patch ahead"), where
        assert "2× more than EPSS before CISA listed them (30.4% vs 14.6%)" in more and "on 20 months of history" in more, where
        assert "In September the predictions added no catch." in more, where                    # true: no claim of September catches
    assert log[4] == "true"                                                                         # both chart views


def test_today_tiles_go_to_their_own_place(tmp_path):
    probe = (SEL + "await pick('2026-09-30');const R=[];"
             "for(const k of ['Exploited','Urgent today','Needs your decision','Monthly patch cycle next','Watching']){showTab('today');await w();"
             "const a=[...document.querySelectorAll('#figs a')].find(x=>x.querySelector('.k').textContent===k);a.click();await w(200);"
             "const f=document.querySelector('.flash');R.push(k+'|'+[...document.querySelectorAll('[role=tabpanel][id^=panel-]')].filter(p=>!p.hidden)[0].id+'>'+(f?f.id||f.className:''));}L.push(...R);")
    log = _page(tmp_path, "", probe)
    assert OK(log), log
    m = dict(x.replace("&gt;", ">").split("|", 1) for x in log if "|" in x)
    assert len(m) == 5, log
    assert m["Exploited"] == "panel-decisions>kev-sec" and m["Urgent today"] == "panel-decisions>pn-sec"
    assert m["Needs your decision"].startswith("panel-decisions>") and m["Needs your decision"] != "panel-decisions>"
    assert m["Monthly patch cycle next"] == "panel-plan>nc-sec" and m["Watching"] == "panel-plan>wa-sec"


def test_proven_on_history_tables_and_people_role_column():
    pa = T[T.index("function paHistBody"):T.index("function renderPA")]
    assert pa.count('<table class="stack ht">') == 2 and "Top 110 a month" in pa and "Top 305 a month" in pa and "Ours, same number" in pa
    assert "Same protection as the CVSS 9+ rule with ' + num(sr.model_patches) + ' patches a month instead of '" in pa
    assert "<ul class=\"blocks1\">" not in pa and "' exploited vulnerabilities not yet in CISA KEV when EPSS first scored them" in pa   # the 185 sits in the ⓘ
    assert "minmax(11.5em,auto)" in T and "title=\"' + esc(m.email) + '\"" in T
