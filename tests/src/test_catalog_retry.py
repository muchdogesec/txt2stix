from unittest.mock import Mock, patch

import pytest
import requests

from txt2stix.catalog_retry import CatalogUnavailable, replay_catalog_retries
from txt2stix.retriever import STIXObjectRetriever


@pytest.fixture
def catalog(monkeypatch):
    monkeypatch.setenv("VULMATCH_BASE_URL", "https://example.invalid/")
    client = STIXObjectRetriever("vulmatch")
    client.session.get = Mock()
    return client


def reply(status, headers=None):
    response = requests.Response()
    response.status_code = status
    response.headers.update(headers or {})
    response._content = b'{"objects":[],"total_results_count":0}'
    return response


@patch("txt2stix.catalog_retry.time.sleep")
def test_saved_cve_recovers_after_deployment(sleep, catalog):
    catalog.session.get.side_effect = [
        reply(521), requests.ConnectionError(), requests.Timeout(), reply(503), reply(200)
    ]
    with replay_catalog_retries():
        assert catalog.get_cve_objects(["CVE-2026-12345"]) == {}
    assert [entry.args[0] for entry in sleep.call_args_list] == [3, 7, 15, 25]
    assert len({str(c) for c in catalog.session.get.call_args_list}) == 1


@patch("txt2stix.catalog_retry.time.sleep")
def test_one_budget_even_when_errors_become_item_diagnostics(sleep, catalog):
    catalog.session.get.side_effect = [reply(429, {"Retry-After": "9"}), reply(200)] + [reply(502)] * 4
    with pytest.raises(CatalogUnavailable), replay_catalog_retries():
        catalog.get_cve_objects(["CVE-2026-12345"])
        for _ in range(3):
            with pytest.raises(CatalogUnavailable):
                catalog.get_cve_objects(["CVE-2026-12346"])
    assert [entry.args[0] for entry in sleep.call_args_list] == [9, 7, 15, 25]
    assert catalog.session.get.call_count == 6
    catalog.session.get.side_effect = [reply(503)]
    with pytest.raises(requests.HTTPError):
        catalog.get_cve_objects(["CVE-2026-12345"])


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422])
def test_permanent_errors_not_retried(catalog, status):
    catalog.session.get.return_value = reply(status)
    with pytest.raises(requests.HTTPError), replay_catalog_retries():
        catalog.get_cve_objects(["CVE-2026-12345"])
    catalog.session.get.assert_called_once()


def test_long_retry_after_fails_closed(catalog):
    catalog.session.get.return_value = reply(429, {"Retry-After": "300"})
    with pytest.raises(CatalogUnavailable), replay_catalog_retries():
        catalog.get_cve_objects(["CVE-2026-12345"])
    catalog.session.get.assert_called_once()
