import os
from unittest.mock import Mock

import pytest
from requests import HTTPError, Response
from stix2 import Identity, Vulnerability, parse

from txt2stix import cve
from txt2stix.bundler import txt2stixBundler
from txt2stix.indicator import _build_observables
from txt2stix.txt2stix import processing_phase
from txt2stix.utils import Txt2StixData


CVE_ID = "CVE-2026-12345"
REPORT = {
    "id": "report--96c63bb0-c966-4612-9ce7-acaf857de505",
    "created_by_ref": "identity--40413944-258c-4d3a-9d9a-4080ac4b51e1",
    "created": "2026-12-12T00:00:00Z",
    "object_marking_refs": ["marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487"],
}


def test_confirmed_catalog_miss_produces_marked_report_scoped_vulnerability():
    bundler = Mock(report=REPORT, cve_lookup=Mock(return_value=None), prefetched_cve_objects={})
    objects, refs = _build_observables(bundler, cve.CVE_MAPPING, {}, "cve-2026-12345", None)

    obj = parse(objects[0], allow_custom=True)
    assert isinstance(obj, Vulnerability)
    assert obj.x_txt2stix_provisional
    assert obj.name == CVE_ID
    assert obj.external_references[0].external_id == CVE_ID
    assert refs == [obj.id]
    assert cve.provisional_cve(CVE_ID, REPORT)["id"] == obj.id
    other_report = dict(REPORT, id="report--c58dc8d5-3696-467b-9a49-93752e55dcf7")
    assert cve.provisional_cve(CVE_ID, other_report)["id"] != obj.id
    bundler.cve_lookup.assert_called_once_with(CVE_ID)


@pytest.mark.parametrize(
    ("status", "payload", "missing"),
    [
        (200, '{"objects":[],"total_results_count":0}', True),
        (404, '{"message":"non-existent page"}', False),
        (429, '{}', False),
        (503, '{}', False),
    ],
)
def test_only_complete_empty_catalog_page_is_a_confirmed_miss(monkeypatch, status, payload, missing):
    response = Response()
    response.status_code = status
    response._content = payload.encode()
    monkeypatch.setenv("VULMATCH_BASE_URL", "https://vulmatch.example")
    monkeypatch.setattr("requests.Session.get", Mock(return_value=response))

    if missing:
        assert cve.lookup_cve(CVE_ID) is None
    else:
        with pytest.raises(HTTPError):
            cve.lookup_cve(CVE_ID)


def test_incomplete_catalog_page_does_not_create_provisional_cve(monkeypatch):
    response = Response()
    response.status_code = 200
    response._content = b'{"objects":[],"total_results_count":1}'
    monkeypatch.setenv("VULMATCH_BASE_URL", "https://vulmatch.example")
    monkeypatch.setattr("requests.Session.get", Mock(return_value=response))

    with pytest.raises(ValueError, match="incomplete vulnerability page"):
        cve.lookup_cve(CVE_ID)


@pytest.mark.skipif(not os.getenv("VULMATCH_BASE_URL"), reason="requires the live Vulmatch catalog")
def test_live_catalog_confirms_missing_cve():
    assert cve.lookup_cve("CVE-2099-987654") is None


def test_saved_extractions_generate_relationship_to_provisional_cve():
    extractors = {
        "pattern_cve_id": Mock(slug="pattern_cve_id", stix_mapping=cve.CVE_MAPPING),
        "ai_cve_id": Mock(slug="ai_cve_id", stix_mapping=cve.CVE_MAPPING),
    }
    bundler = txt2stixBundler(
        name="CVE report", identity=Identity(name="Publisher"), tlp_level="clear",
        description="Two CVE mentions", confidence=None, extractors=extractors, labels=[],
    )
    canonical = Vulnerability(name="CVE-2026-23456")
    bundler.cve_lookup = Mock(side_effect=[None, canonical])
    saved = Txt2StixData(
        extractions={
            "pattern": [{"type": "pattern_cve_id", "id": "first", "value": CVE_ID}],
            "ai-model": [{"type": "ai_cve_id", "id": "second", "value": canonical.name}],
        },
        relationships={
            "relationships": [
                {"source_ref": "first", "target_ref": "second", "relationship_type": "related-to"}
            ]
        },
    )

    processing_phase(bundler, "Two CVE mentions", saved)

    temporary = saved.extractions["pattern"][0]["cve_object_id"]
    assert saved.pending_cve_ids == [CVE_ID]
    relationship = next(obj for obj in bundler.bundle.objects if obj["type"] == "relationship")
    assert relationship.source_ref == temporary
    assert relationship.target_ref == canonical.id
    assert relationship.id in bundler.report["object_refs"]
