import json
from pathlib import Path
from unittest.mock import MagicMock, call, patch
import uuid

import pytest
from txt2stix.bundler import txt2stixBundler, TLP_LEVEL
from txt2stix.common import MinorException
from . import utils
from dateutil.parser import parse as parse_date
from stix2 import ExtensionDefinition, Identity, MarkingDefinition, Relationship
from stix2extensions import Weakness, PaymentCard, Procedure
from txt2stix.admiralty import (
    ADMIRALTY_INFORMATION_CREDIBILITY,
    ADMIRALTY_SOURCE_RELIABILITY,
)
from txt2stix import admiralty as admiralty_module
from txt2stix.pap_levels import PAP_LEVEL

dummy_identity = Identity(
    **{
        "type": "identity",
        "spec_version": "2.1",
        "id": "identity--b1ae1a15-abcd-431e-b990-1b9678f35e15",
        "name": "Test Identity",
    }
)

ADMIRALTY_BUNDLE_PATH = (
    Path(__file__).resolve().parents[1] / "data" / "admiralty" / "all_objects_bundle.json"
)
ADMIRALTY_BUNDLE_DATA = json.loads(ADMIRALTY_BUNDLE_PATH.read_text())


@pytest.fixture
def mock_admiralty_fetch(monkeypatch):
    def get(url, timeout):
        response = MagicMock()
        response.json.return_value = ADMIRALTY_BUNDLE_DATA
        response.raise_for_status.return_value = None
        return response

    admiralty_module.prepare.cache_clear()
    monkeypatch.setattr(admiralty_module, "ADMIRALTY__OBJECTS", {})
    monkeypatch.setattr(admiralty_module.requests, "get", get)
    yield
    admiralty_module.prepare.cache_clear()


@pytest.mark.parametrize(
    ["tlp_level", "identity", "created", "modified"],
    [
        ("red", None, None, "2024-01-01T16:00:00.000Z"),
        ("green", None, "2024-10-09T16:00:00.000Z", None),
        ("amber", dummy_identity, None, "2024-01-01T16:00:00.000Z"),
        ("clear", None, "2024-10-09T16:00:00.000Z", "2024-01-01T16:00:00.000Z"),
    ],
)
def test_constructor(tlp_level, identity, created, modified):
    report_id = str(uuid.uuid4())
    bundler = txt2stixBundler(
        "n",
        identity,
        tlp_level,
        "",
        0,
        [],
        [],
        report_id,
        created=created,
        modified=modified,
    )
    assert bundler.tlp_level.name == tlp_level
    assert bundler.report["id"] == "report--" + report_id
    assert bundler.tlp_level.value["id"] in bundler.report["object_marking_refs"]
    assert bundler.report["published"] == bundler.report["created"]
    if identity:
        assert identity == bundler.identity, "passed identity ignored"
    else:
        assert (
            bundler.identity == bundler.default_identity
        ), "default identity must be used if no identity is passed"
    assert (
        bundler.report["created_by_ref"] == bundler.identity["id"]
    ), "report not using bundler.identity"
    if not modified:
        assert (
            bundler.report["modified"] == bundler.report["created"]
        ), "modified and created should be the same if modified is not passed"
    else:
        assert parse_date(bundler.report["modified"]) == parse_date(modified)
    if created:
        assert parse_date(bundler.report["created"]) == parse_date(created)

    assert (
        bundler.identity in bundler.bundle.objects
    ), "identity must be in bundle.objects"
    assert (
        bundler.tlp_level.value in bundler.bundle.objects
    ), "tlp_level marking definition must be in bundle.objects"
    assert bundler.report in bundler.bundle.objects, "report must be in bundle.objects"


def test_tlp_extension_definition_and_creator_always_imported():
    from txt2stix.tlp_levels import TLP_2_0_EXTENSION_DEFINITION
    from txt2stix.common import CISA_IDENTITY

    bundler = txt2stixBundler(
        name="TLP extension test",
        identity=None,
        tlp_level="clear",
        description="",
        confidence=None,
        extractors=[],
        labels=[],
    )
    assert TLP_2_0_EXTENSION_DEFINITION in bundler.bundle.objects
    assert CISA_IDENTITY in bundler.bundle.objects
    assert bundler.bundle.objects.count(CISA_IDENTITY) == 1


@pytest.mark.parametrize(
    "obj",
    [
        Weakness(name="test weakness"),
        PaymentCard(value="1234567891011"),
    ],
)
def test_add_ref(bundler, obj):
    bundler.add_ref(obj)
    assert obj in bundler.bundle.objects
    assert obj.id in bundler.added_objects


def test_cached_extension_is_included_in_each_bundle(monkeypatch):
    definition = ExtensionDefinition(
        id="extension-definition--3dc9c77a-9790-5cd0-94d5-2337871b886b",
        created_by_ref=dummy_identity.id,
        name="Procedure",
        schema="https://example.test/procedure.json",
        version="1.0.0",
        extension_types=["new-sdo"],
    )
    load = MagicMock(return_value=definition)
    monkeypatch.setitem(txt2stixBundler.EXTENSION_MAPPING, "procedure", None)
    monkeypatch.setattr(txt2stixBundler, "load_stix_object_from_url", load)
    procedure = Procedure(name="Test procedure")

    for bundle in (utils.dummy_bundler(), utils.dummy_bundler()):
        bundle.add_ref(procedure)
        bundle.add_ref(procedure)
        assert [obj["id"] for obj in bundle.bundle.objects].count(definition.id) == 1
        assert definition.id not in bundle.report["object_refs"]

    load.assert_called_once()


def test_add_indicator(bundler):
    mocked_extractor = MagicMock()
    bundler.all_extractors = dict(placeholder_extractor=mocked_extractor)
    mocked_related_refs = MagicMock()
    mocked_observables = MagicMock()
    with (
        patch.object(txt2stixBundler, "new_indicator") as mock_new_indicator,
        patch("txt2stix.bundler.build_observables") as mock_build_observables,
    ):
        extracted_dict = dict(
            type="placeholder_extractor", value="test value", id="extract-19"
        )
        mock_build_observables.return_value = mocked_observables, mocked_related_refs
        bundler.add_indicator(extracted_dict, True)

        mock_new_indicator.assert_called_once_with(
            mocked_extractor, mocked_extractor.stix_mapping, extracted_dict["value"]
        )
        mock_build_observables.assert_called_once_with(
            bundler,
            mocked_extractor.stix_mapping,
            mock_new_indicator.return_value,
            extracted_dict["value"],
            mocked_extractor,
        )
        assert bundler.id_map[extracted_dict["id"]] == mocked_related_refs


def test_add_indicator_rejects_empty_values(bundler):
    """Test that add_indicator raises MinorException for None or empty extracted values."""
    extracted_dict_empty = {"id": "ex-1", "type": "test_type", "value": ""}
    mocked_extractor = MagicMock()
    bundler.all_extractors = dict(test_type=mocked_extractor)

    with pytest.raises(MinorException, match="extracted value is empty"):
        bundler.add_indicator(extracted_dict_empty, add_standard_relationship=False)


def test_add_indicator_sets_id_map():
    extractor = MagicMock()
    extractor.stix_mapping = "domain-name"
    extractor.slug = "testslug"
    extractor.version = "1.0"

    bundler = txt2stixBundler(
        name="Test",
        identity=None,
        tlp_level="red",
        description="desc",
        confidence=20,
        extractors={"domain": extractor},
        labels=[],
    )

    # patch build_observables to return one object
    with patch("txt2stix.bundler.build_observables") as mock_build:
        mock_build.return_value = (
            [
                {
                    "type": "domain-name",
                    "id": "domain-name--926a1335-a4d7-40d3-804c-3aa53da6fc9e",
                    "value": "test.com",
                }
            ],
            ["domain-name--926a1335-a4d7-40d3-804c-3aa53da6fc9e"],
        )

        extracted = {"type": "domain", "value": "test.com", "id": "testid"}
        bundler.add_indicator(extracted, add_standard_relationship=False)

        assert "testid" in bundler.id_map
        assert bundler.id_map["testid"] == [
            "domain-name--926a1335-a4d7-40d3-804c-3aa53da6fc9e"
        ]
        assert (
            "domain-name--926a1335-a4d7-40d3-804c-3aa53da6fc9e" in bundler.id_value_map
        )


def test_add_indicator_raises_minor_exception():
    extractor = MagicMock()
    extractor.stix_mapping = "domain-name"
    extractor.slug = "testslug"
    extractor.version = "1.0"

    bundler = txt2stixBundler(
        name="Test",
        identity=None,
        tlp_level="red",
        description="desc",
        confidence=20,
        extractors={"domain": extractor},
        labels=[],
    )

    # patch build_observables to return one object
    with (
        patch("txt2stix.bundler.build_observables") as mock_build,
        pytest.raises(MinorException),
    ):
        mock_build.return_value = ([], [])

        extracted = {"type": "domain", "value": "test.com", "id": "testid"}
        bundler.add_indicator(extracted, add_standard_relationship=False)


def test_flow_objects(bundler):

    obj = {"id": "indicator--123", "type": "indicator", "name": "x"}
    bundler.flow_objects = [obj, bundler.report]

    assert "indicator--123" in bundler.id_value_map
    assert obj in bundler.bundle.objects
    assert {d["id"] for d in bundler.flow_objects} == {
        "report--d9f3b306-e7fe-4074-b89a-33ce54280718",
        "extension-definition--fb9c968a-745b-4ade-9b25-c324172197f4",
        "identity--d673f8cb-c168-42da-8ed4-0cb26725f86c",
        "indicator--123",
    }


def test_add_standard_relationship(bundler):

    bundler.id_value_map["identity--6493ad42-ec4d-4260-b2e9-3f3a1110193c"] = "valA"
    bundler.id_value_map["phone-number--8764871f-6521-4401-bbf2-a17538435f49"] = "valB"

    bundler.add_standard_relationship(
        "identity--6493ad42-ec4d-4260-b2e9-3f3a1110193c",
        "phone-number--8764871f-6521-4401-bbf2-a17538435f49",
        "xx-related-to",
    )
    assert "relationship--290e1319-7a95-5f51-b2c5-463f896cb35a" in bundler.added_objects

    found = [
        obj
        for obj in bundler.bundle.objects
        if obj["id"] == "relationship--290e1319-7a95-5f51-b2c5-463f896cb35a"
    ][0]
    assert found.description == "valA xx related to valB"
    assert found.relationship_type == "related-to"  # renamed cause invalid
    assert found.source_ref == "identity--6493ad42-ec4d-4260-b2e9-3f3a1110193c"
    assert found.target_ref == "phone-number--8764871f-6521-4401-bbf2-a17538435f49"


@pytest.fixture
def bundler():
    return txt2stixBundler(
        name="Test",
        identity=None,
        tlp_level="amber",
        description="desc",
        confidence=30,
        extractors={},
        labels=[],
        report_id="d9f3b306-e7fe-4074-b89a-33ce54280718",
    )


def test_add_ai_relationship(bundler):
    bundler.id_map["ex1"] = [
        "phone-number--8764871f-6521-4401-bbf2-a17538435f49",
        "indicator--401855b2-bd7a-444f-95b1-723efbdba33b",
    ]
    bundler.id_map["ex2"] = ["identity--6493ad42-ec4d-4260-b2e9-3f3a1110193c"]
    bundler.id_value_map["identity--6493ad42-ec4d-4260-b2e9-3f3a1110193c"] = "valA"
    bundler.id_value_map["phone-number--8764871f-6521-4401-bbf2-a17538435f49"] = "valB"

    with patch.object(
        txt2stixBundler, "add_standard_relationship"
    ) as mock_add_standard_relationship:
        bundler.add_ai_relationship(
            dict(source_ref="ex1", target_ref="ex2", relationship_type="in-use-by")
        )
        mock_add_standard_relationship.assert_any_call(
            "phone-number--8764871f-6521-4401-bbf2-a17538435f49",
            "identity--6493ad42-ec4d-4260-b2e9-3f3a1110193c",
            "in-use-by",
        )
        mock_add_standard_relationship.assert_any_call(
            "indicator--401855b2-bd7a-444f-95b1-723efbdba33b",
            "identity--6493ad42-ec4d-4260-b2e9-3f3a1110193c",
            "in-use-by",
        )


def test_add_ai_relationship_skips_self_edges_and_retains_distinct_targets(bundler):
    observable = "phone-number--8764871f-6521-4401-bbf2-a17538435f49"
    indicator = "indicator--401855b2-bd7a-444f-95b1-723efbdba33b"
    bundler.id_map["source"] = [observable, indicator]
    bundler.id_map["alias"] = [observable]

    with patch.object(bundler, "add_standard_relationship") as add_relationship:
        bundler.add_ai_relationship(
            dict(source_ref="source", target_ref="source", relationship_type="related-to")
        )
        add_relationship.assert_not_called()
        bundler.add_ai_relationship(
            dict(source_ref="source", target_ref="alias", relationship_type="related-to")
        )
    add_relationship.assert_called_once_with(indicator, observable, "related-to")


def test_add_summary(bundler):
    summary = "This is a summary"
    bundler.add_summary(summary, "some-random-ai-provider")
    assert bundler.summary == summary
    assert (
        dict(
            external_id="some-random-ai-provider",
            source_name="txt2stix_ai_summary",
            description=summary,
        )
        in bundler.report["external_references"]
    )


def test_process_observables_and_process_relationships():
    extractor = MagicMock()
    extractor.stix_mapping = "domain-name"
    extractor.slug = "testslug"
    extractor.version = "1.0"

    bundler = txt2stixBundler(
        name="Test Process",
        identity=None,
        tlp_level="amber_strict",
        description="desc",
        confidence=90,
        extractors={"domain": extractor},
        labels=[],
    )

    with patch("txt2stix.bundler.build_observables") as mock_build:
        mock_build.return_value = (
            [
                {
                    "type": "domain-name",
                    "id": "domain-name--5b35eddb-c7fc-43c6-859b-36bb859ebb7c",
                    "value": "foo.com",
                }
            ],
            ["domain-name--5b35eddb-c7fc-43c6-859b-36bb859ebb7c"],
        )
        bundler.process_observables([{"type": "domain", "value": "foo.com"}])

        assert bundler.observables_processed == 1
        assert (
            "domain-name--5b35eddb-c7fc-43c6-859b-36bb859ebb7c" in bundler.id_value_map
        )

    # test process_relationships
    bundler.id_map = {"ai_src": ["a"], "ai_tgt": ["b"]}
    with patch.object(bundler, "add_standard_relationship") as mock_add_rel:
        bundler.process_relationships(
            [
                {
                    "source_ref": "ai_src",
                    "target_ref": "ai_tgt",
                    "relationship_type": "controls",
                }
            ]
        )
        mock_add_rel.assert_called_once_with("a", "b", "controls")


def test_process_observables__records_error():
    extractor = MagicMock()
    extractor.stix_mapping = "domain-name"
    extractor.slug = "testslug"
    extractor.version = "1.0"

    bundler = txt2stixBundler(
        name="Test Process",
        identity=None,
        tlp_level="amber_strict",
        description="desc",
        confidence=90,
        extractors={"domain": extractor},
        labels=[],
    )

    data1 = {"type": "domain", "value": "foo.com"}
    data2 = {"type": "domain", "value": "foo.bar"}
    input_data = [data1, data2]
    with patch.object(
        txt2stixBundler, "add_indicator", side_effect=[Exception, lambda x: x]
    ) as mock_build:
        bundler.process_observables(input_data)
        assert "error" in data1
        assert "error" not in data2


def test_tlp_level_values():
    values = TLP_LEVEL.values()
    assert all(v.type == "marking-definition" for v in values)
    assert len(values) == 5


def test_tlp_level_get_by_enum():
    assert TLP_LEVEL.get(TLP_LEVEL.CLEAR) == TLP_LEVEL.CLEAR


def test_tlp_level_get_by_string():
    assert TLP_LEVEL.get("clear") == TLP_LEVEL.CLEAR
    assert TLP_LEVEL.get("amber_strict") == TLP_LEVEL.AMBER_STRICT
    assert TLP_LEVEL.get("amber+strict") == TLP_LEVEL.AMBER_STRICT
    assert TLP_LEVEL.get("amber-strict") == TLP_LEVEL.AMBER_STRICT


def test_relationship_types(bundler):
    relationship = bundler.new_relationship(
        "email-addr--b2e7528e-0693-57c1-8f2c-5cc679fb61fc",
        "domain-name--8f17bb97-632c-57ca-8856-879a3fd651ce",
        "sent-from",
    )
    assert (
        relationship["relationship_type"] == "related-to"
    ), "unsupported relationship type must be fallback to `related-to`"
    relationship = bundler.new_relationship(
        "domain-name--8f17bb97-632c-57ca-8856-879a3fd651ce",
        "ipv4-addr--b2e7528e-0693-57c1-8f2c-5cc679fb61fc",
        "resolves-to",
    )
    assert (
        relationship["relationship_type"] == "resolves-to"
    ), "relationship type is supported"


def test_confidence_field_initialization():
    """Test that confidence field is properly initialized in the report."""
    # Test with None confidence
    bundler_none = txt2stixBundler(
        name="Test None",
        identity=None,
        tlp_level="amber",
        description="test description",
        confidence=None,
        extractors={},
        labels=[],
    )
    assert (
        bundler_none.report["confidence"] is None
    ), "confidence should be None when not set"

    # Test with specific confidence value
    bundler_50 = txt2stixBundler(
        name="Test 50",
        identity=None,
        tlp_level="amber",
        description="test description",
        confidence=50,
        extractors={},
        labels=[],
    )
    assert bundler_50.report["confidence"] == 50, "confidence should be 50"

    # Test with confidence = 0
    bundler_0 = txt2stixBundler(
        name="Test 0",
        identity=None,
        tlp_level="amber",
        description="test description",
        confidence=0,
        extractors={},
        labels=[],
    )
    assert bundler_0.report["confidence"] == 0, "confidence should be 0"

    # Test that confidence can be updated (simulating threat_score assignment)
    bundler_updatable = txt2stixBundler(
        name="Test Updatable",
        identity=None,
        tlp_level="amber",
        description="test description",
        confidence=None,
        extractors={},
        labels=[],
    )
    assert bundler_updatable.report["confidence"] is None
    bundler_updatable.report["confidence"] = 75
    assert (
        bundler_updatable.report["confidence"] == 75
    ), "confidence should be updatable to 75"


def test_to_json__empty_object_refs(bundler):
    json_output = json.loads(bundler.to_json())
    assert json_output["type"] == "bundle"
    json_objects = json_output["objects"]
    report = next(obj for obj in json_objects if obj["type"] == "report")
    assert report["id"] == "report--d9f3b306-e7fe-4074-b89a-33ce54280718"
    assert report["object_refs"] == [bundler.identity["id"]]


@pytest.mark.parametrize(
    (
        "source_reliability",
        "information_credibility",
        "expected_admiralty_markings",
    ),
    [
        (None, None, 0),
        ("A", None, 1),
        (None, 1, 1),
        ("B", 2, 2),
    ],
)
def test_admiralty_markings(
    source_reliability,
    information_credibility,
    expected_admiralty_markings,
    mock_admiralty_fetch,
):
    bundler = txt2stixBundler(
        name="Admiralty test",
        identity=None,
        tlp_level="clear",
        description="test description",
        confidence=None,
        extractors={},
        labels=[],
        admiralty_source_reliability=source_reliability,
        admiralty_information_credibility=information_credibility,
    )

    assert len(bundler.admiralty_markings) == expected_admiralty_markings
    for marking in bundler.admiralty_markings:
        assert marking in bundler.bundle.objects
        assert marking.id in bundler.report["object_marking_refs"]

    assert len(bundler.report["object_marking_refs"]) == (
        2 + expected_admiralty_markings
    )


def test_admiralty_markings_propagate_to_report_specific_objects(
    mock_admiralty_fetch,
):
    bundler = txt2stixBundler(
        name="Admiralty test",
        identity=None,
        tlp_level="clear",
        description="test description",
        confidence=None,
        extractors={},
        labels=[],
        admiralty_source_reliability="A",
        admiralty_information_credibility=1,
    )
    extractor = MagicMock(slug="test", version="1")

    indicator = bundler.new_indicator(extractor, "domain-name", "example.com")
    relationship = bundler.new_relationship(
        "domain-name--8f17bb97-632c-57ca-8856-879a3fd651ce",
        "ipv4-addr--b2e7528e-0693-57c1-8f2c-5cc679fb61fc",
        "resolves-to",
    )

    assert indicator["object_marking_refs"] == bundler.report["object_marking_refs"]
    assert list(relationship.object_marking_refs) == bundler.report[
        "object_marking_refs"
    ]


def test_admiralty_markings_do_not_propagate_to_reusable_objects(
    mock_admiralty_fetch,
):
    extractor = MagicMock(
        stix_mapping="campaign",
        slug="test_campaign",
        version="1_0",
    )
    bundler = txt2stixBundler(
        name="Admiralty test",
        identity=None,
        tlp_level="red",
        description="test description",
        confidence=None,
        extractors={"test_campaign": extractor},
        labels=[],
        admiralty_source_reliability="A",
        admiralty_information_credibility=1,
    )

    bundler.add_indicator(
        {"type": "test_campaign", "value": "Reusable campaign", "id": "ex-0"},
        add_standard_relationship=False,
    )

    campaign = next(obj for obj in bundler.bundle.objects if obj["type"] == "campaign")
    admiralty_ids = {marking.id for marking in bundler.admiralty_markings}
    assert admiralty_ids.isdisjoint(campaign.object_marking_refs)
    assert list(campaign.object_marking_refs) == [
        TLP_LEVEL.CLEAR.value.id,
        bundler.default_marking.id,
    ]


@pytest.mark.parametrize(
    ("pap_level", "expected_pap_markings"),
    [
        (None, 0),
        ("clear", 1),
        ("green", 1),
        ("AMBER", 1),
        ("red", 1),
        ("white", 1),
    ],
)
def test_pap_markings(pap_level, expected_pap_markings):
    bundler = txt2stixBundler(
        name="PAP test",
        identity=None,
        tlp_level="clear",
        description="test description",
        confidence=None,
        extractors={},
        labels=[],
        pap_level=pap_level,
    )

    if expected_pap_markings:
        assert bundler.pap_marking is not None
        assert bundler.pap_marking in bundler.bundle.objects
        assert bundler.pap_marking.id in bundler.report["object_marking_refs"]
        assert bundler.pap_marking == PAP_LEVEL.get(pap_level).value
    else:
        assert bundler.pap_marking is None

    assert len(bundler.report["object_marking_refs"]) == (
        2 + expected_pap_markings
    )


def test_pap_extension_definition_and_creator_imported_once():
    from txt2stix.pap_levels import PAP_EXTENSION_DEFINITION
    from txt2stix.common import CISA_IDENTITY

    bundler = txt2stixBundler(
        name="PAP extension test",
        identity=None,
        tlp_level="clear",
        description="",
        confidence=None,
        extractors={},
        labels=[],
        pap_level="amber",
    )

    assert PAP_EXTENSION_DEFINITION in bundler.bundle.objects
    assert CISA_IDENTITY in bundler.bundle.objects
    # CISA is the creator of both the TLP 2.0 and PAP extensions, and must
    # only be imported into the bundle once even though both markings use it.
    assert bundler.bundle.objects.count(CISA_IDENTITY) == 1


def test_pap_marking_propagates_to_report_specific_objects():
    bundler = txt2stixBundler(
        name="PAP test",
        identity=None,
        tlp_level="clear",
        description="test description",
        confidence=None,
        extractors={},
        labels=[],
        pap_level="amber",
    )
    extractor = MagicMock(slug="test", version="1")

    indicator = bundler.new_indicator(extractor, "domain-name", "example.com")
    relationship = bundler.new_relationship(
        "domain-name--8f17bb97-632c-57ca-8856-879a3fd651ce",
        "ipv4-addr--b2e7528e-0693-57c1-8f2c-5cc679fb61fc",
        "resolves-to",
    )

    assert indicator["object_marking_refs"] == bundler.report["object_marking_refs"]
    assert list(relationship.object_marking_refs) == bundler.report[
        "object_marking_refs"
    ]


def test_pap_marking_does_not_propagate_to_reusable_objects():
    extractor = MagicMock(
        stix_mapping="campaign",
        slug="test_campaign",
        version="1_0",
    )
    bundler = txt2stixBundler(
        name="PAP test",
        identity=None,
        tlp_level="red",
        description="test description",
        confidence=None,
        extractors={"test_campaign": extractor},
        labels=[],
        pap_level="red",
    )

    bundler.add_indicator(
        {"type": "test_campaign", "value": "Reusable campaign", "id": "ex-0"},
        add_standard_relationship=False,
    )

    campaign = next(obj for obj in bundler.bundle.objects if obj["type"] == "campaign")
    assert bundler.pap_marking.id not in campaign.object_marking_refs
    assert list(campaign.object_marking_refs) == [
        TLP_LEVEL.CLEAR.value.id,
        bundler.default_marking.id,
    ]


def test_pap_and_admiralty_together(mock_admiralty_fetch):
    bundler = txt2stixBundler(
        name="PAP + Admiralty test",
        identity=None,
        tlp_level="clear",
        description="test description",
        confidence=None,
        extractors={},
        labels=[],
        admiralty_source_reliability="A",
        admiralty_information_credibility=1,
        pap_level="green",
    )

    assert bundler.pap_marking.id in bundler.report["object_marking_refs"]
    assert len(bundler.admiralty_markings) == 2
    assert len(bundler.report["object_marking_refs"]) == 2 + 2 + 1


def test_pap_invalid_value_raises():
    with pytest.raises(KeyError):
        txt2stixBundler(
            name="PAP test",
            identity=None,
            tlp_level="clear",
            description="test description",
            confidence=None,
            extractors={},
            labels=[],
            pap_level="black",
        )


def test_to_json__with_object_refs(bundler):
    bundler.report["object_refs"] = ["ipv4-addr--0a4dd580-16b8-482c-93bd-8f5f004f8082"]
    json_output = json.loads(bundler.to_json())
    report = next(obj for obj in json_output["objects"] if obj["type"] == "report")
    assert report["object_refs"] == ["ipv4-addr--0a4dd580-16b8-482c-93bd-8f5f004f8082"]


def test_cve_creator_is_exported_without_enlarging_relationship_endpoints(bundler):
    creator = Identity(name="Catalog creator")
    cve = {
        "type": "vulnerability",
        "spec_version": "2.1",
        "id": f"vulnerability--{uuid.uuid4()}",
        "name": "CVE-2025-1234",
        "created": "2025-01-01T00:00:00Z",
        "modified": "2025-01-01T00:00:00Z",
        "created_by_ref": creator.id,
    }
    other_cve = dict(cve, id=f"vulnerability--{uuid.uuid4()}", name="CVE-2025-1235")
    bundler.imported_cve_objects = {obj["id"]: obj for obj in (cve, other_cve)}
    bundler.id_map["extracted-cve"] = [cve["id"]]
    bundler.report["object_refs"] = [cve["id"]]
    with patch("txt2stix.bundler.STIXObjectRetriever") as retriever:
        lookup = retriever.return_value.get_cve_metadata
        lookup.return_value = [dict(creator)]
        bundle = json.loads(bundler.to_json())

    lookup.assert_called_once_with(cve, {creator.id})
    assert creator.id in {obj["id"] for obj in bundle["objects"]}
    report = next(obj for obj in bundle["objects"] if obj["type"] == "report")
    assert report["object_refs"] == [cve["id"]]
    assert bundler.id_map["extracted-cve"] == [cve["id"]]


def test_prefetched_cve_bundle_records_missing_value_without_refetch(bundler):
    from txt2stix import get_all_extractors

    names = [f"CVE-2026-{number:04}" for number in range(1000, 1008)]
    objects = {
        name: dict(type="vulnerability", spec_version="2.1",
                   id=f"vulnerability--{uuid.uuid4()}", name=name,
                   created="2026-01-01T00:00:00Z", modified="2026-01-01T00:00:00Z")
        for name in names
    }
    bundler.all_extractors = get_all_extractors()
    extractions = [
        dict(type="pattern_cve_id", value=name, stix_mapping="vulmatch-cve-id")
        for name in names
    ]
    with patch("txt2stix.bundler.prefetch_cve_objects",
               return_value={**{name: objects[name] for name in names[:-1]}, names[-1]: None}), patch(
                   "txt2stix.indicator.retrieve_stix_objects"
               ) as lookup:
        bundler.process_observables(extractions)
    lookup.assert_not_called()
    assert set(bundler.report["object_refs"]) >= {objects[name]["id"] for name in names[:-1]}
    assert objects[names[-1]]["id"] not in bundler.report["object_refs"]
    assert "could not find" in extractions[-1]["error"]


def test_vulmatch_batch_timeout_reaches_the_bundle_caller(bundler, monkeypatch):
    from requests.exceptions import Timeout
    from txt2stix.retriever import VulmatchBatchError
    from txt2stix.txt2stix import process_extracts

    monkeypatch.setenv("VULMATCH_BASE_URL", "https://lookup.invalid")
    rows = [dict(type="pattern_cve_id", stix_mapping="vulmatch-cve-id",
                 value=f"CVE-2026-{n:04}") for n in range(1000, 1100)]
    with patch("txt2stix.retriever.requests.Session.get", side_effect=Timeout) as get:
        with pytest.raises(VulmatchBatchError):
            process_extracts(bundler, {"pattern": rows})
    assert get.call_count == 1
    assert not any("error" in row for row in rows)


def test_ai_and_literal_enterprise_alias_share_one_graph_object():
    from txt2stix.attack_flow import get_techniques_from_extracted_objects
    from txt2stix.extractions import parse_extraction_config
    from txt2stix.lookups import extract_all
    from txt2stix.retriever import STIXObjectRetriever
    from txt2stix.utils import get_include_path

    text = "The report cites (T1574.002)."
    ai_type = "ai_mitre_attack_enterprise"
    lookup_type = "lookup_mitre_attack_enterprise_id"
    catalog = parse_extraction_config(get_include_path())
    extractors = {key: catalog[key] for key in (ai_type, lookup_type)}
    bundler = txt2stixBundler("Graph parity", None, "clear", text, 0, extractors, [])
    [literal] = extract_all([extractors[lookup_type]], text)
    literal["id"] = "lookup"
    ai = {"id": "ai", "type": ai_type, "value": "T1574.001"}
    technique = {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": "attack-pattern--11111111-1111-4111-8111-111111111111",
        "created": "2020-01-01T00:00:00.000Z",
        "modified": "2020-01-01T00:00:00.000Z",
        "name": "Synthetic catalog technique",
        "external_references": [{"source_name": "mitre-attack", "external_id": "T1574.001"}],
        "x_mitre_domains": ["enterprise-attack"],
        "x_mitre_platforms": ["Windows"],
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "defense-evasion"}],
    }
    with patch.object(STIXObjectRetriever, "get_attack_object", return_value=[technique]) as lookup:
        bundler.process_observables([ai, literal])
        lookup.assert_called_once_with("enterprise", "T1574.001")

    assert "error" not in ai and "error" not in literal
    assert literal["value"] == "T1574.002"
    assert bundler.id_map["ai"] == bundler.id_map["lookup"] == [technique["id"]]
    bundler.add_ai_relationship({"source_ref": "ai", "target_ref": "lookup", "relationship_type": "related-to"})
    assert bundler.report["object_refs"].count(technique["id"]) == 1
    assert sum(obj["id"] == technique["id"] for obj in bundler.bundle.objects) == 1
    assert not any(obj["type"] == "relationship" for obj in bundler.bundle.objects)
    tactics = {"enterprise-attack": {"defense-evasion": {"external_references": [{"external_id": "TA0005"}]}}}
    assert set(get_techniques_from_extracted_objects(bundler.bundle.objects, tactics)) == {"T1574.001"}


def test_relationship_endpoints_are_report_local(bundler):
    bundler.id_map["ex1"] = ["previous"]
    bundler.id_value_map["previous"] = "previous value"
    other = txt2stixBundler("next", None, "clear", "", 0, [], [])
    other.id_map["ex2"] = ["current"]
    rel = dict(source_ref="ex1", target_ref="ex2", relationship_type="uses")
    with patch.object(other, "add_standard_relationship") as add:
        other.add_ai_relationship(rel)
        add.assert_not_called()
        other.id_map["ex1"] = ["local"]
        other.add_ai_relationship(rel)
        add.assert_called_once_with("local", "current", "uses")
    assert "previous" not in other.id_value_map
    assert bundler.id_map["ex1"] == ["previous"]


def test_failed_conversion_does_not_publish_relationship_mapping(bundler):
    bundler.all_extractors = {"source": MagicMock(stix_mapping="domain-name")}
    with patch.object(bundler, "new_indicator", return_value={}), patch(
        "txt2stix.bundler.build_observables", return_value=([{}], ["absent"])
    ), patch("txt2stix.bundler.parse_stix", side_effect=ValueError("bad object")):
        bundler.process_observables([{"id": "ex1", "value": "example.org", "type": "source"}])
    assert "ex1" not in bundler.id_map
