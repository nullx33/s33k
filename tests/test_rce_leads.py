"""v0.16.0: KAIDOKU v0.14's RCE leads come first in a vet, in the report and
over MCP, and CVEs seen only on distro builds are a count, never rows."""

import json

from s33k import report
from test_mcp_server import JOB, RECORD, call, finished_vet, homes  # noqa: F401 (homes is a fixture)


def cve(cve_id, tier, ip="203.0.113.5", why="", label=None, level=None):
    labels = {"rce_lead": "RCE LEAD", "rce_watch": "RCE watch", "other": "other", "distro_build": "distro build"}
    r = {"cve": {"id": cve_id, "cvss": {"score": 9.8, "version": "3.1"}, "kev": None},
         "epss": {"probability": 0.5}, "verdict": {"label": "PATCH NOW", "level": "critical"},
         "found_on": [{"ip": ip, "hosts": ["api.example.test"]}],
         "tier": {"tier": tier, "label": label or labels[tier], "why": why}}
    if level:
        r["version_confidence"] = {"level": level}
    return r


LEAD = cve("CVE-2021-44228", "rce_lead", why="RCE lead: exploited in the wild, version matches. Worth testing by hand.")
RESULTS = [LEAD, cve("CVE-2020-29396", "rce_watch"), cve("CVE-2023-44487", "other"),
           cve("CVE-2019-0211", "distro_build", ip="18.188.202.130"),
           cve("CVE-2021-44790", "distro_build", ip="18.188.202.130")]


def rec(results=RESULTS):
    return {"target": "example.test", "leads": [], "versions": {}, "cves": {"results": results, "missing": []}}


# --- the report ---------------------------------------------------------------

def test_the_tally_counts_rce_leads():
    assert "1 RCE lead(s) to test by hand" in report.tally(rec())
    assert "RCE lead" not in report.tally(rec(RESULTS[1:]))


def test_rce_leads_are_named_in_the_summary_before_anything_else():
    text = report.markdown(rec())
    summary = text.index("## Summary")
    named = text.index("**RCE leads (test first):** CVE-2021-44228 (203.0.113.5)")
    assert summary < named < text.index("## CVEs MONOMI saw")


def test_the_cve_section_puts_leads_first_and_collapses_distro_builds():
    text = report.markdown(rec())
    section = text[text.index("## CVEs MONOMI saw"):]
    assert section.index("### RCE leads (test these first)") < section.index("| CVE | Tier |")
    assert "exploited in the wild, version matches" in section
    assert "| CVE-2021-44228 | **RCE LEAD** |" in section and "| CVE-2023-44487 | other |" in section
    assert "CVE-2019-0211" not in section and "CVE-2021-44790" not in section
    assert "2 more CVE(s) seen only on distro builds aren't listed" in section


def test_doubtful_versions_get_a_note():
    text = report.markdown(rec([cve("CVE-2020-29396", "rce_watch", level="doubtful")]))
    assert "1 CVE(s) rest on Shodan software that doesn't fit the server's name" in text


def test_a_run_from_before_kaidoku_v014_still_renders():
    old = [{"cve": {"id": "CVE-2024-0001", "cvss": {}, "kev": None}, "epss": None,
            "verdict": {"label": "SCHEDULE"}, "found_on": []}]
    text = report.markdown(rec(old))
    assert "| CVE-2024-0001 | - | SCHEDULE |" in text and "RCE lead" not in text


# --- over MCP -------------------------------------------------------------------

def test_vet_status_lists_rce_leads_first_with_why(homes):  # noqa: F811
    finished_vet(homes, record=dict(RECORD, cves={"results": RESULTS, "missing": []}))
    out = call("vet_status", {"job_id": JOB})
    keys = list(out)
    assert keys.index("rce_leads") < keys.index("cves_by_host") < keys.index("cves")
    (lead,) = out["rce_leads"]
    assert lead["id"] == "CVE-2021-44228" and lead["tier"] == "rce_lead"
    assert lead["why"].startswith("RCE lead: exploited in the wild")
    assert "not proof" in out["rce_leads_note"]
    assert [r["id"] for r in out["cves"]] == ["CVE-2021-44228", "CVE-2020-29396", "CVE-2023-44487"]
    assert out["cves_distro_build"] == 2 and "backported" in out["cves_distro_build_note"]
    assert all(row["ip"] != "18.188.202.130" for row in out["cves_by_host"])


def test_no_leads_no_lead_keys(homes):  # noqa: F811
    finished_vet(homes, record=dict(RECORD, cves={"results": RESULTS[1:3], "missing": []}))
    out = call("vet_status", {"job_id": JOB})
    assert "rce_leads" not in out and "cves_distro_build" not in out
    json.dumps(out)                                       # still plain JSON for the MCP client
