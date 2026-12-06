"""End-to-end tests on the offline fixtures (no network, no API key)."""

import json

from pqc_readiness.reporting import render_html, write_csv, write_json


def test_inventory_counts(result):
    inv = result["infrastructure"]["inventory"]
    assert inv["ips_in_scope"] == 5
    assert inv["ips_with_data"] == 4 and inv["ips_without_data"] == 1
    assert inv["services"] == 11 and inv["services_with_crypto_metadata"] == 8
    assert inv["crypto_protocols"] == {"tls": 5, "ssh": 3}


def test_pq_status(services):
    assert services["198.51.100.10:22/tcp"]["pq_kex_status"] == "pq_preferred"
    assert services["198.51.100.10:443/tcp"]["pq_kex_status"] == "pq_supported"
    assert services["198.51.100.11:443/tcp"]["pq_kex_status"] == "classical_only"   # kex_groups == [] (tested)
    assert services["198.51.100.13:8443/tcp"]["pq_kex_status"] == "unknown"         # TLS 1.3, groups not reported
    assert services["198.51.100.13:80/tcp"]["assessed"] is False


def test_legacy_service_findings_and_tier(services):
    s = services["198.51.100.11:443/tcp"]
    ids = {f["id"] for f in s["findings"]}
    assert {"F-LEGACY-PROTOCOL", "F-BROKEN-ALGORITHM", "F-NO-FORWARD-SECRECY", "F-NO-TLS13", "F-NO-PQ-KEX",
            "F-WEAK-PREFERRED", "F-CERT-EXPIRED"} <= ids
    assert s["priority"]["tier"] == 1


def test_preferred_vs_negotiated_preserved(services):
    s = services["198.51.100.11:443/tcp"]
    sym = s["functions"]["symmetric_encryption"]
    assert [v["raw"] for v in sym["negotiated"]] == ["AES256-SHA"]
    assert all(v["evidence"] == "negotiated_by_scanner" for v in sym["negotiated"])
    assert any(v["preferred"] for v in sym["preferred"])
    # remaining accepted algorithms preserved
    labels = {v["label"] for v in sym["offered"]}
    assert {"Triple DES", "RC4 / RC2"} <= labels


def test_cnsa_alignment(services):
    ssh = services["198.51.100.12:2222/tcp"]
    assert ssh["cnsa"]["cnsa1"]["capable"] == "yes"
    assert ssh["cnsa"]["cnsa2"]["capable"] == "no"       # host key is ECDSA, CNSA 2.0 needs ML-DSA-87
    assert "public_key" in ssh["cnsa"]["cnsa2"]["functions_without_approved_option"]
    tls = services["198.51.100.12:443/tcp"]
    # ECDHE curve is not reported by Shodan -> indeterminate, never assumed
    assert tls["cnsa"]["cnsa1"]["capable"] == "indeterminate"


def test_certificate_parsed_from_chain(services):
    s = services["198.51.100.10:443/tcp"]
    pk = s["functions"]["public_key"]["offered"][0]
    assert pk["params"] == {"curve": "P-256"}
    sig = s["functions"]["signature"]["offered"][0]
    assert sig["params"]["key_curve"] == "P-384" and sig["rule_id"] == "sig.ecdsa.p384-sha384"


def test_information_gaps_recorded(services):
    s = services["198.51.100.13:8443/tcp"]
    descriptions = " ".join(g["description"] for g in s["gaps"])
    assert "unstable" in descriptions and "versions" in descriptions
    assert s["stale"] is True
    smtp = services["198.51.100.11:25/tcp"]
    assert any("Accepted cipher suite list not available" in g["description"] for g in smtp["gaps"])


def test_prioritisation_order(result, services):
    tiers = [services[sid]["priority"]["tier"] for sid in result["prioritized_services"]]
    assert tiers == sorted(tiers)
    assert len(result["prioritized_services"]) == 8


def test_recommendations(result):
    ids = [r["id"] for r in result["recommendations"]]
    assert ids[0] == "R1" and "R3" in ids and "R8" in ids
    r3 = next(r for r in result["recommendations"] if r["id"] == "R3")
    assert "198.51.100.11:22/tcp" in r3["affected_services"]


def test_outputs(result, tmp_path):
    p = write_json(result, tmp_path / "a.json")
    assert json.loads(p.read_text())["meta"]["tool"] == "pqc-readiness"
    c = write_csv(result, tmp_path / "o.csv")
    assert c.read_text().count("\n") > 100
    html = render_html(json.loads(p.read_text()))      # report renders from saved JSON
    assert "<script" in html and "198.51.100.11:443/tcp" in html
    assert "http://" not in html.split("<style>")[0]    # self-contained: no external assets
    assert "<link" not in html


def test_html_escapes_untrusted_banner_data(result):
    import copy
    r = copy.deepcopy(result)
    r["services"][0]["product"] = "<script>alert(1)</script>"
    assert "<script>alert(1)</script>" not in render_html(r)
