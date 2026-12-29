"""Offline conversion tests for already classified observables."""

from unittest.mock import Mock

import pytest
import requests
from stix2 import parse

from txt2stix import get_all_extractors
from txt2stix.bundler import txt2stixBundler
from txt2stix.common import MinorException
from txt2stix.indicator import BadDataException, build_observables
from txt2stix.lookups import extract_all, find_all, load_lookup
from txt2stix.retriever import STIXObjectRetriever, country_code, resolve_catalog_name


@pytest.fixture
def bundler(monkeypatch):
    monkeypatch.setenv("CTIBUTLER_BASE_URL", "https://example.invalid")
    return txt2stixBundler("test", None, "clear", "", None, get_all_extractors(), None)


@pytest.mark.parametrize(
    "value,slug,name,mime",
    [
        ("example.PS1", "ai_file_name", "example.PS1", None),
        ("example.PDF", "ai_file_name", "example.PDF", "application/pdf"),
        (".env", "ai_file_name", ".env", None),
        ("/var/www/index.php", "ai_directory_unix_file", "index.php", None),
        (r"C:\Windows\driver.sys", "ai_directory_windows_with_file", "driver.sys", None),
    ],
)
def test_typed_files_preserve_names_and_resolve_references(bundler, value, slug, name, mime):
    item = dict(id="original", type=slug, value=value)
    bundler.process_observables([item])
    assert "error" not in item
    [file_id] = bundler.id_map["original"]
    obj = next(obj for obj in bundler.bundle.objects if obj["id"] == file_id)
    file = parse(obj.serialize())
    assert file.name == name
    assert file.get("mime_type") == mime
    if value != name:
        assert any(x["id"] == file.parent_directory_ref for x in bundler.bundle.objects)


@pytest.mark.parametrize("value", ["file.notvalid", "badfile.wtf", "x\x00.ps1", "../x.sys", "x.ps1/", "/path", "https://host/x.php"])
def test_do_not_invent_filenames(bundler, value):
    item = dict(id="original", type="ai_file_name", value=value)
    bundler.process_observables([item])
    assert "error" in item and "original" not in bundler.id_map


@pytest.mark.parametrize("value", ["DE", "de", " DEU ", "Germany", "gERMANY"])
def test_normalized_country_is_first_and_only_endpoint(monkeypatch, bundler, value):
    region = {"type": "location", "id": "region"}
    country = {"type": "location", "country": "DE", "id": "de"}
    fetch = Mock(return_value=[region, country])
    monkeypatch.setattr(STIXObjectRetriever, "get_location_bundle", fetch)
    objects, endpoints = build_observables(bundler, "ctibutler-location-with-regions", {}, value, None)
    fetch.assert_called_once_with("DE")
    assert objects == [country, region]
    assert endpoints == ["de"]


@pytest.mark.parametrize("value", ["EU", "Germ", "Unknown", "Europe", "DE/../BE"])
def test_country_does_not_guess(value):
    with pytest.raises(MinorException, match="unresolved ISO"):
        country_code(value)


def test_region_is_not_a_country_fallback(monkeypatch, bundler):
    monkeypatch.setattr(STIXObjectRetriever, "get_location_bundle", Mock(return_value=[{"type": "location", "id": "region"}]))
    with pytest.raises(BadDataException, match="matching country"):
        build_observables(bundler, "ctibutler-location-with-regions", {}, "DE", None)


@pytest.mark.parametrize(
    "slug,value", [("lookup_disarm_name", "Content"), ("lookup_disarm_name", "None"),
                   ("lookup_mitre_atlas_name", "Data"), ("lookup_mitre_atlas_name", "Model")]
)
def test_generic_names_skipped_in_new_text_and_diagnosed_on_replay(bundler, slug, value):
    extractor = bundler.all_extractors[slug]
    load_lookup(extractor)
    assert not find_all(extractor, value)
    assert not extract_all([extractor], value)
    item = dict(id="saved", type=slug, value=value)
    bundler.process_observables([item])
    assert item["error"] == "generic catalog name requires an explicit ID"
    assert "saved" not in bundler.id_map


def test_sector_unknown_is_unresolved_not_a_fabricated_identity(bundler):
    item = dict(id="sector", type="ai_sector", value="Unknown")
    bundler.process_observables([item])
    assert item["error"] == "unresolved sector classification"
    assert "sector" not in bundler.id_map


@pytest.mark.parametrize("mapping", ["ctibutler-mitre-atlas-name", "ctibutler-disarm-name", "ctibutler-sector-name"])
def test_precise_active_name_only(monkeypatch, bundler, mapping):
    fetch = Mock(return_value=[{"name": "Partial Example"}] * 20 + [
        {"name": "Example", "revoked": True}, {"name": "Example", "x_mitre_deprecated": True},
        {"name": "EXAMPLE", "id": "chosen"},
    ])
    monkeypatch.setattr(STIXObjectRetriever, "get_objects_by_name", fetch)
    objects, refs = build_observables(bundler, mapping, {}, "Example", None)
    assert objects == [{"name": "EXAMPLE", "id": "chosen"}]
    assert refs == ["chosen"]
    fetch.return_value.append({"name": "Example", "id": "another"})
    with pytest.raises(MinorException, match="found 2"):
        resolve_catalog_name(mapping, "Example")
    with pytest.raises(MinorException, match="found 0"):
        resolve_catalog_name(mapping, "Other")


def test_diagnostics_never_include_request_url(monkeypatch, bundler):
    response = requests.Response()
    response.status_code = 503
    exc = requests.HTTPError("sensitive query", response=response)
    monkeypatch.setattr(STIXObjectRetriever, "get_objects_by_name", Mock(side_effect=exc))
    item = dict(type="ai_sector", value="Education")
    bundler.process_observables([item])
    assert item["error"] == "catalog lookup HTTP 503"


@pytest.mark.parametrize("matrix", ["enterprise", "mobile", "ics"])
def test_attack_version_applies_only_to_requested_matrix(monkeypatch, matrix):
    from txt2stix.retriever import attack_versions

    monkeypatch.setenv("CTIBUTLER_BASE_URL", "https://example.invalid")
    client = STIXObjectRetriever()
    page = Mock()
    page.json.return_value = {
        "objects": [{"x_mitre_shortname": "test", "external_references": [{"external_id": "T1"}]}],
        "page_results_count": 1, "page_size": 50,
    }
    client.session.get = Mock(return_value=page)
    with attack_versions({matrix: "18.1"}):
        client.get_attack_object(matrix, "T1010")
        client.get_attack_objects(matrix, ["T1010"])
        assert client.get_attack_tactics(matrix)["version"] == "18.1"
        client.get_objects_by_alias("Example", "attack-" + matrix)
        client.get_objects_by_name("Example", "attack-" + matrix)
        client.get_objects_by_id("T1010", "attack-" + matrix)
        client.retrieve_object_by_id("T1010", "attack-" + matrix)
        assert client.session.get.call_count == 7
        assert all(c.kwargs["params"]["attack_version"] == "18.1" for c in client.session.get.call_args_list)
        client.get_attack_object("ics" if matrix != "ics" else "mobile", "T1010")
        assert "attack_version" not in client.session.get.call_args.kwargs["params"]
    client.get_attack_object(matrix, "T1010")
    assert "attack_version" not in client.session.get.call_args.kwargs["params"]


def test_saved_version_never_reuses_newer_catalog_or_alias(monkeypatch, bundler):
    from txt2stix.retriever import attack_versions, retrieve_stix_objects

    fetch = Mock(return_value=[{"id": "new"}])
    monkeypatch.setattr(STIXObjectRetriever, "get_attack_object", fetch)
    cache = {}
    def lookup():
        return retrieve_stix_objects("ctibutler-mitre-attack-enterprise-id", "T1574.002", enterprise_attack_cache=cache)
    assert lookup() == [{"id": "new"}]
    fetch.assert_called_once_with("enterprise", "T1574.001")
    fetch.return_value = [{"id": "old"}]
    with pytest.raises(RuntimeError):
        with attack_versions({"enterprise": "14.1"}):
            assert lookup() == lookup() == [{"id": "old"}]
            fetch.assert_called_with("enterprise", "T1574.002")
            raise RuntimeError
    assert lookup() == [{"id": "new"}]
    assert fetch.call_count == 2


@pytest.mark.parametrize("versions", [{"other": "18.0"}, {"ics": "18.0&foo"}, {"mobile": None}])
def test_invalid_version_overrides_fail_closed(versions):
    from txt2stix.retriever import attack_versions

    with pytest.raises(ValueError):
        with attack_versions(versions):
            pytest.fail("invalid override")


def test_unavailable_snapshot_never_falls_back_to_latest(monkeypatch):
    from txt2stix.retriever import attack_versions

    client = STIXObjectRetriever()
    monkeypatch.setattr(client, "_retrieve_objects", Mock(return_value=[]))
    with attack_versions({"enterprise": "18.1"}):
        with pytest.raises(MinorException, match="no tactics"):
            client.get_attack_tactics("enterprise")
    client._retrieve_objects.assert_called_once()
