import pytest

from analyst import matching, profile


@pytest.fixture
def prof():
    return profile.load()


@pytest.fixture
def m(prof):
    return matching.Matcher(prof)            # layers 1-2 only (retrieval tested separately)


def test_demo_profile_loads(prof):
    assert len(prof.assets) == 28 and prof.tz == "America/New_York"
    assert prof.settings["safety_net"] == {"min_percentile": 99.5, "max_items": 5}


def test_profile_validation(tmp_path):
    (tmp_path / "settings.toml").write_text('timezone = "UTC"\n')
    (tmp_path / "assets.csv").write_text("asset_id,vendor,product,exposure,criticality,owner_team\n"
                                         "X1,Acme,Widget,on-the-moon,high,Ops\n")
    (tmp_path / "aliases.csv").write_text("alias_vendor,alias_product,asset_id,source\nfoo,,NOPE,ciso\n")
    with pytest.raises(profile.ProfileError) as e:
        profile.load(tmp_path)
    assert "exposure" in str(e.value) and "unknown asset_id" in str(e.value)


@pytest.mark.parametrize("vendor,product,asset,layer", [
    ("Fortinet, Inc.", "FortiOS", "A01", "alias"),                         # Project 1 cleaning removes "Inc."
    ("Microsoft", "Windows Server 2022", "A04", "fuzzy"),
    ("Microsoft Corporation", "Exchange Server Subscription Edition", "A03", "fuzzy"),
    ("Apache Software Foundation", "Apache Tomcat", "A12", "fuzzy"),
    ("Linux", "Linux", "A21", "alias"),                                     # explicit alias row
    ("Cloud Software Group", "NetScaler ADC", "A02", "alias"),
    ("Zoom Video Communications, Inc.", "Zoom Workplace for Windows", "A17", "fuzzy"),   # vendor alias + fuzzy product
    ("Apple", "iOS and iPadOS", "A26", "alias"),
    ("Red Hat", "Red Hat Enterprise Linux 9", "A28", "fuzzy"),
])
def test_true_matches(m, vendor, product, asset, layer):
    r = m.match_pair(vendor, product)
    assert (r["status"], r["asset_id"], r["layer"]) == ("matched", asset, layer)


@pytest.mark.parametrize("vendor,product", [
    ("Microsoft", "Edge"),                     # vendor is ours, product is not
    ("Cisco", "Secure Email Gateway"),         # Cisco declared only for IOS XE
    ("Red Hat", "OpenShift Container Platform"),
    ("Apple", "Safari"),
    ("SomePluginAuthor", "Contact Form for WordPress"),   # plugin, not WordPress core
    ("IBM", "Db2"),
])
def test_non_matches(m, vendor, product):
    assert m.match_pair(vendor, product)["status"] != "matched"


def test_vendor_missing_uses_cna_alias(m):
    r = m.match_pair(None, None, cna="psirt@fortinet.com")
    assert r["status"] == "candidate" and r["asset_id"] == "A01"             # vendor known, product not stated


def test_product_match_under_other_vendor_is_only_candidate(m):
    r = m.match_pair("Progress Software Corporation", "MOVEit Transfer")
    assert r["status"] == "matched"                                          # cleaning: "software corporation" removed
    r = m.match_pair("Ipswitch", "MOVEit Transfer")                          # old owner name
    assert r["status"] == "candidate" and "vendor" in r["evidence"]


def test_match_cve_uses_all_affected_pairs(m):
    pairs = [("Microsoft", "Windows 11 Version 24H2"), ("Microsoft", "Windows Server 2025"),
             ("Microsoft", "Microsoft Office LTSC 2024")]
    r = m.match_cve(pairs, "Microsoft", "Windows 11 Version 24H2", "secure@microsoft.com")
    assert r["status"] == "matched" and r["asset_id"] in {"A04", "A25"} and r["also_matches"]


def test_needs_review_from_description(m):
    r = m.match_cve([], None, None, "cve@mitre.org", "A flaw in Apache Tomcat allows request smuggling.")
    assert r["status"] == "needs_review" and r["asset_id"] == "A12"         # one-word product + vendor both named
    r = m.match_cve([], None, None, "cve@mitre.org", "A crash when opening a crafted image in the viewer.")
    assert r["status"] == "none"
    r = m.match_cve([], None, None, "cve@mitre.org", "An issue in MOVEit Transfer before 2025.1 allows SQL injection.")
    assert r["status"] == "needs_review" and r["asset_id"] == "A06"


def test_retrieval_layer_finds_rebranded_name(prof):
    import pandas as pd
    names = pd.DataFrame({"part": "a", "vendor": ["citrix", "citrix", "acme", "fortinet"],
                          "product": ["netscaler_application_delivery_controller", "netscaler_gateway", "widget",
                                      "fortiproxy"], "title": ""})
    r = matching.CpeRetriever(prof.assets, names, min_similarity=0.3)
    hit = r.query("Unknown Holdings NetScaler Application Delivery Controller")
    assert hit and hit["asset_id"] == "A02" and "netscaler" in hit["evidence"]
    assert r.query("Acme widget") is None                     # closest names do not belong to an asset


def test_retrieval_not_used_for_other_products_of_a_declared_vendor(prof):
    """Product-level rule: a declared vendor's OTHER products are not assets (8 Sep: SharePoint -> Exchange)."""
    import pandas as pd
    names = pd.DataFrame({"part": "a", "vendor": ["microsoft", "microsoft"],
                          "product": ["exchange_server", "sharepoint_server"], "title": ""})
    m = matching.Matcher(prof, matching.CpeRetriever(prof.assets, names, min_similarity=0.1, top=5))
    r = m.match_pair("Microsoft", "Microsoft SharePoint Server Subscription Edition")
    assert r["status"] == "none" and "not this product" in r["evidence"]
    assert m.match_pair("Microsoft", "Microsoft Exchange Server 2019 CU 14")["status"] == "matched"


@pytest.mark.parametrize("vendor,product", [
    ("Microsoft", "SQL Server 2022 on Windows Server"),
    ("Veritas", "Backup Exec Agent for Windows Server"),
    ("Trend Micro", "Deep Security Agent for Windows Server 2019"),
])
def test_product_running_on_an_asset_is_not_that_asset(prof, vendor, product):
    """Audit 2026-12-05: another product 'for/on Windows Server' must not count as Windows Server."""
    m = matching.matcher_for(prof)                          # with the retrieval layer, if the index is built
    r = m.match_pair(vendor, product)
    assert r["status"] == "none" or r.get("asset_id") != "A04", r


def test_platform_rule_keeps_the_asset_named_first(m):
    assert m.match_pair("Microsoft", "Windows Server 2019 for x64-based Systems")["asset_id"] == "A04"
    assert m.match_pair("Mozilla", "Firefox for iOS")["asset_id"] == "A15"     # known gap, documented
    assert matching.runs_on("deep security agent for windows server 2019", "windows server")
    assert not matching.runs_on("windows server 2019 for x64 based systems", "windows server")


@pytest.mark.parametrize("vendor,product", [
    ("Jenkins Project", "Jenkins Gradle Plugin"), ("Jenkins Project", "Jenkins Pipeline: Groovy Libraries Plugin"),
    ("Automattic", "WordPress plugin Jetpack"), ("Google", "Chrome extension Foo"), ("Mozilla", "Firefox add-on Bar"),
])
def test_addon_of_an_asset_is_not_that_asset(m, vendor, product):
    assert m.match_pair(vendor, product)["status"] == "none"


def test_addon_rule_keeps_the_core_product(m):
    assert m.match_pair("Jenkins Project", "Jenkins")["asset_id"] == "A24"
    assert m.match_pair("WordPress", "WordPress")["asset_id"] == "A19"


def test_support_stream_add_on_is_still_the_product():
    from analyst.matching import is_addon
    assert not is_addon("red hat enterprise linux 8.4 extended update support long-life add-on", "red hat enterprise linux")
    assert is_addon("jenkins gradle plugin", "jenkins")
