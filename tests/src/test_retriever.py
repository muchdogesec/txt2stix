from unittest import mock

import pytest
from txt2stix.common import MinorException
from txt2stix.retriever import (
    STIXObjectRetriever,
    _retrieve_stix_objects,
    retrieve_stix_objects,
)


@pytest.fixture(scope="session")
def f():
    return open("/tmp/ww2.txt", "w+")


@pytest.mark.parametrize(
    ["stix_mapping", "kb_id", "expected_ids"],
    [
        (
            "ctibutler-mitre-attack-enterprise-id",
            "T1548",
            ["attack-pattern--67720091-eee3-4d2d-ae16-8264567f6f5b"],
        ),
        (
            "ctibutler-mitre-attack-mobile-id",
            "S1095",
            ["malware--24c8f6db-71e0-41ef-a1dc-83399a5b17e5"],
        ),
        (
            "ctibutler-mitre-attack-ics-id",
            "M0915",
            ["course-of-action--2f0160b7-e982-49d7-9612-f19b810f1722"],
        ),
        (
            "ctibutler-mitre-capec-id",
            "CAPEC-1",
            ["attack-pattern--92cdcd3d-d734-4442-afc3-4599f261498b"],
        ),
        (
            "ctibutler-mitre-cwe-id",
            "CWE-349",
            ["weakness--b7ed8589-a9c7-586c-a3b6-873ae8f8a9c7"],
        ),
        (
            "ctibutler-mitre-attack-enterprise-name",
            "2015 Ukraine Electric Power Attack",
            ["campaign--46421788-b6e1-4256-b351-f8beffd1afba"],
        ),
        (
            "ctibutler-mitre-attack-enterprise-aliases",
            "Operation Sharpshooter",
            ["campaign--37764c78-2a99-46d1-a7ea-6454b9bf93a0"],
        ),
        (
            "ctibutler-mitre-attack-mobile-name",
            "Impair Defenses",
            [
                "attack-pattern--20b0931a-8952-42ca-975f-775bad295f1a",
                "x-mitre-detection-strategy--5560747b-ad67-478e-b3f2-14e55864e532",
            ],
        ),
        (
            "ctibutler-mitre-attack-mobile-aliases",
            "Storm-0875",
            ["intrusion-set--44d37b89-a739-4810-9111-0d2617a8939b"],
        ),
        (
            "ctibutler-mitre-attack-ics-name",
            "Program Upload",
            [
                "attack-pattern--3067b85e-271e-4bc5-81ad-ab1a81d411e3",
                "x-mitre-detection-strategy--6f921aa8-deb3-4286-8101-26a7cbe80c0e",
            ],
        ),
        (
            "ctibutler-mitre-attack-ics-aliases",
            "BROMINE",
            ["intrusion-set--1c63d4ec-0a75-4daa-b1df-0d11af3d3cc1"],
        ),
        (
            "ctibutler-mitre-capec-name",
            "Overflow Buffers",
            ["attack-pattern--77e51461-7843-411c-a90e-852498957f76"],
        ),
        (
            "ctibutler-mitre-cwe-name",
            "Insufficient Encapsulation",
            (
                "weakness--46444370-fe00-5368-8d39-17fc39e4cacb",
                "weakness--b0a3b7a9-fefa-5435-8336-4d2e019597f8",
            ),
        ),
        (
            "ctibutler-location",
            "NG",
            ("location--6dbe266a-c149-5ba3-8b39-74f1b5063312",),
        ),
        (
            "ctibutler-location-with-regions",
            "NG",
            [
                "location--6dbe266a-c149-5ba3-8b39-74f1b5063312",
                "location--097ca10f-e203-53c0-8f9d-2634ac58bc1b",
                "location--48451447-0bc6-517a-aff5-a779d3a24a21",
                "location--ccb963ba-9370-5eeb-80e3-c8d8738275ed",
                "relationship--28b54976-c9a6-586c-9378-18556f917d3c",
                "relationship--3cb6677e-c141-56c0-ba3e-6f9d03fa8487",
                "relationship--769ac179-c26b-5ca0-abde-d61667962b82",
            ],
        ),
        (
            "ctibutler-mitre-atlas-id",
            "AML.T0050",
            ["attack-pattern--07421f1a-a5ae-5936-9713-c77e4758177c"],
        ),
        (
            "ctibutler-mitre-atlas-name",
            "Defense Evasion",
            ["x-mitre-tactic--22a483dc-1102-5fd0-94bd-b4259c537274", "attack-pattern--1f612544-c939-5d60-ad34-2d0644622e1f"],
        ),
        (
            "ctibutler-disarm-id",
            "T0131.001",
            ["attack-pattern--db0a00c8-7913-5895-b0a2-a7378eaab591"],
        ),
        (
            "ctibutler-disarm-name",
            "Develop Narratives",
            ["x-mitre-tactic--ec5943c5-cf40-59dd-a7ed-c2175fc9727a"],
        ),
        (
            "vulmatch-cve-id",
            "CVE-2025-7943",
            ["vulnerability--e4390a73-9288-5fd4-aa54-6a9b906bb174"],
        ),
        (
            "vulmatch-cpe-id",
            "cpe:2.3:h:qualcomm:sd821:-:*:*:*:*:*:*:*",
            ["software--4e0ea65d-90b0-5582-a1d6-b69d5472fbb2"],
        ),
        (
            "ctibutler-sector-alias",
            "High Tech",
            ["identity--f929f43d-bfa2-5630-aee6-81f3cfcff5fe"],
        ),
        (
            "ctibutler-sector-name",
            "Healthcare services",
            ["identity--e3c438a2-8f01-5f3a-b17a-e8c2735f4d18"],
        ),
    ],
)
def test_retrieve_objects(stix_mapping, kb_id, expected_ids, f):
    objects = retrieve_stix_objects(stix_mapping, kb_id)
    assert objects != None
    object_ids = {x["id"] for x in objects}
    assert object_ids == set(expected_ids)


@pytest.mark.parametrize(
    ("knowledge_base", "method_name"),
    [("disarm-id", "get_objects_by_id"), ("disarm-name", "get_objects_by_name")],
)
def test_disarm_retrieval_uses_lookup_version(
    knowledge_base, method_name, monkeypatch
):
    monkeypatch.setenv("CTIBUTLER_BASE_URL", "https://example.invalid")
    with mock.patch.object(STIXObjectRetriever, method_name, return_value=[{}]) as method:
        _retrieve_stix_objects("ctibutler", knowledge_base, "value")

    assert method.call_args.kwargs["disarm_version"] == "1.6"


def test_lookup_sets_timeout_for_all_requests(monkeypatch):
    from txt2stix.retriever import LOOKUP_TIMEOUT

    monkeypatch.setenv("CTIBUTLER_BASE_URL", "https://example.test")
    retriever = STIXObjectRetriever()
    response = mock.Mock()
    response.json.return_value = {
        "objects": [],
        "latest": "test-version",
    }
    retriever.session.get = mock.Mock(return_value=response)

    assert retriever.get_attack_tactics("enterprise") == {"version": "test-version"}
    assert retriever.retrieve_object_by_id("T1000", "attack-enterprise")
    assert retriever.session.get.call_count == 3
    assert all(
        call.kwargs["timeout"] == LOOKUP_TIMEOUT
        for call in retriever.session.get.call_args_list
    )


def test_prefetch_aborts_on_malformed_page(monkeypatch):
    from txt2stix.retriever import VulmatchBatchError, prefetch_cve_objects

    monkeypatch.setenv("VULMATCH_BASE_URL", "https://lookup.invalid")
    monkeypatch.setenv("VULMATCH_API_KEY", "test")
    ids = [f"CVE-2026-{number:04}" for number in range(1000, 1051)]
    response = mock.Mock()
    response.json.return_value = {
        "objects": [{"name": item, "type": "vulnerability"} for item in ids[:49]],
        "total_results_count": 49,
    }
    malformed = mock.Mock()
    malformed.json.return_value = {
        "objects": [{"name": ids[-1], "type": "identity"}],
        "total_results_count": 1,
    }
    with mock.patch("txt2stix.retriever.requests.Session.get",
                    side_effect=[response, malformed]) as get:
        with pytest.raises(VulmatchBatchError):
            prefetch_cve_objects([*ids, ids[0], "bad,id"])
    assert [c.kwargs["params"]["page_size"] for c in get.call_args_list] == [50, 1]
    assert all(c.kwargs["timeout"] == (5, 30) for c in get.call_args_list)


def test_prefetch_does_not_query_for_small_groups():
    from txt2stix.retriever import prefetch_cve_objects

    with mock.patch("txt2stix.retriever.requests.Session.get") as get:
        assert prefetch_cve_objects(["CVE-2026-12345"] * 20) == {}
    get.assert_not_called()


@pytest.mark.parametrize(
    ("matrix", "reported", "requested"),
    [
        ("enterprise", "T1574.002", "T1574.001"),
        ("enterprise", "T1574.001", "T1574.001"),
        ("enterprise", "T9999.999", "T9999.999"),
        ("mobile", "T1574.002", "T1574.002"),
        ("ics", "T1574.002", "T1574.002"),
    ],
)
def test_retrieve_attack_id_uses_catalog_successor_only_for_enterprise(
    matrix, reported, requested
):
    objects = [{"type": "attack-pattern"}]
    with mock.patch.object(
        STIXObjectRetriever, "get_attack_object", return_value=objects
    ) as get_object:
        result = retrieve_stix_objects(f"ctibutler-mitre-attack-{matrix}-id", reported)

    get_object.assert_called_once_with(matrix, requested)
    assert result == objects


def test_enterprise_attack_cache_shares_successful_alias_lookups_within_document():
    mapping = "ctibutler-mitre-attack-enterprise-id"
    objects = [{"type": "attack-pattern"}]
    cache = {}
    with mock.patch.object(STIXObjectRetriever, "get_attack_object", return_value=objects) as get:
        for value in ("T1574.002", "T1574.001", "T1574.002"):
            assert retrieve_stix_objects(mapping, value, enterprise_attack_cache=cache) == objects
        get.assert_called_once_with("enterprise", "T1574.001")
        assert retrieve_stix_objects(mapping, "T1574.001", enterprise_attack_cache={}) == objects
        assert get.call_count == 2


def test_enterprise_attack_cache_leaves_unavailable_results_retryable():
    mapping = "ctibutler-mitre-attack-enterprise-id"
    objects = [{"type": "attack-pattern"}]
    cache = {}
    with mock.patch.object(STIXObjectRetriever, "get_attack_object", side_effect=[[], objects]) as get:
        with pytest.raises(MinorException):
            retrieve_stix_objects(mapping, "T1574.002", enterprise_attack_cache=cache)
        assert not cache
        assert retrieve_stix_objects(mapping, "T1574.002", enterprise_attack_cache=cache) == objects
        assert get.call_count == 2
