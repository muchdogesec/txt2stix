import logging
import re
from pathlib import Path
from urllib.parse import urljoin
import dotenv, os
import stix2
import requests

from txt2stix.common import MinorException
from txt2stix.lookups import load_enterprise_attack_revoked_ids
from txt2stix.utils import get_include_path

dotenv.load_dotenv()

LOOKUP_TIMEOUT = (5, 30)
CVE_LOOKUP_BATCH_SIZE = 50
MIN_CVES_FOR_PREFETCH = 8


class UnsupportedRemoteExtraction(MinorException):
    pass


class VulmatchBatchError(RuntimeError):
    """Stop bundle generation when a catalog lookup cannot be completed."""


class STIXObjectRetriever:
    def __init__(self, host="ctibutler") -> None:
        if host == "ctibutler":
            self.api_root = os.environ["CTIBUTLER_BASE_URL"] + "/"
            self.api_key = os.environ.get("CTIBUTLER_API_KEY")
        elif host == "vulmatch":
            self.api_root = os.environ["VULMATCH_BASE_URL"] + "/"
            self.api_key = os.environ.get("VULMATCH_API_KEY")
        else:
            raise UnsupportedRemoteExtraction("The type `%s` is not supported", host)

        self.session = requests.Session()
        self.session.headers.update(
            {
                "API-KEY": self.api_key,
            }
        )

    def get_attack_object(self, matrix, attack_id):
        endpoint = urljoin(self.api_root, f"v1/attack-{matrix}/objects/{attack_id}/")
        return self._retrieve_objects(endpoint)

    def get_attack_tactics(self, matrix):
        endpoint = urljoin(
            self.api_root, f"v1/attack-{matrix}/objects/?attack_type=Tactic"
        )
        version_url = urljoin(self.api_root, f"v1/attack-{matrix}/versions/installed/")
        tactics = self._retrieve_objects(endpoint)
        version = self.session.get(version_url, timeout=LOOKUP_TIMEOUT)
        version.raise_for_status()
        retval = dict(version=version.json()["latest"])
        for tac in tactics:
            retval[tac["x_mitre_shortname"]] = tac
            retval[tac["external_references"][0]["external_id"]] = tac
        return retval

    def get_attack_objects(self, matrix, attack_ids):
        endpoint = urljoin(
            self.api_root,
            f"v1/attack-{matrix}/objects/?attack_id={','.join(attack_ids)}",
        )
        return self._retrieve_objects(endpoint)

    def get_objects_by_id(self, id, type, **query_params):
        return self._retrieve_objects(
            urljoin(self.api_root, f"v1/{type}/objects/{id}/"),
            query_params=query_params,
        )
    
    def retrieve_object_by_id(self, id, type):
        endpoint = urljoin(self.api_root, f"v1/{type}/objects/{id}/")
        resp = self.session.get(endpoint, timeout=LOOKUP_TIMEOUT)
        resp.raise_for_status()
        return [resp.json()]

    def get_cve_objects(self, identifiers):
        """Resolve unversioned CVEs in a bounded page keyed by canonical name."""
        endpoint = urljoin(self.api_root, "v1/cve/objects/")
        expected = set(identifiers)
        response = self.session.get(
            endpoint,
            params={"cve_id": ",".join(identifiers), "page_size": len(identifiers)},
            timeout=LOOKUP_TIMEOUT,
        )
        response.raise_for_status()
        page = response.json()
        objects = {}
        for obj in page["objects"]:
            name = obj["name"]
            if name not in expected or name in objects or obj["type"] != "vulnerability":
                raise ValueError("Vulmatch returned an unexpected vulnerability")
            objects[name] = obj
        if page["total_results_count"] != len(objects):
            raise ValueError("Vulmatch returned an incomplete vulnerability page")
        return objects

    def get_location_objects(self, id):
        return self._retrieve_objects(
            urljoin(self.api_root, f"v1/location/objects/?alpha2_code={id}")
        )
    
    def get_location_bundle(self, id):
        endpoint = urljoin(self.api_root, f"v1/location/objects/{id}/bundle/?types=location,relationship")
        return self._retrieve_objects(endpoint, key="objects")

    def get_objects_by_name(self, name, type, **query_params):
        return self._retrieve_objects(
            urljoin(self.api_root, f"v1/{type}/objects/?name={name}"),
            query_params=query_params,
        )

    def get_objects_by_alias(self, alias, type):
        return self._retrieve_objects(
            urljoin(self.api_root, f"v1/{type}/objects/?alias={alias}")
        )

    def _retrieve_objects(self, endpoint, key="objects", query_params=None):
        data = []
        page = 1
        query_params = query_params or {}
        while True:
            resp = self.session.get(
                endpoint,
                params=dict(page=page, page_size=50, **query_params),
                timeout=LOOKUP_TIMEOUT,
            )
            resp.raise_for_status()
            d = resp.json()
            if len(d[key]) == 0:
                break
            data.extend(d[key])
            page += 1
            if d["page_results_count"] < d["page_size"]:
                break
        return data


def canonical_enterprise_attack_id(value):
    aliases = load_enterprise_attack_revoked_ids(Path(get_include_path()) / "lookups")
    return aliases.get(value, value)


def _retrieve_stix_objects(host, knowledge_base, filter_value):
    retreiver = STIXObjectRetriever(host)
    match knowledge_base:
        ### ATT&CK by ID
        case "mitre-attack-ics-id":
            return retreiver.get_attack_object("ics", filter_value)
        case "mitre-attack-mobile-id":
            return retreiver.get_attack_object("mobile", filter_value)
        case "mitre-attack-enterprise-id":
            return retreiver.get_attack_object("enterprise", canonical_enterprise_attack_id(filter_value))

        ### Others by ID
        case "mitre-capec-id":
            return retreiver.get_objects_by_id(filter_value, "capec")
        case "mitre-atlas-id":
            return retreiver.get_objects_by_id(filter_value, "atlas")
        case "disarm-id":
            return retreiver.get_objects_by_id(
                filter_value, "disarm", disarm_version="1.6"
            )
        case "mitre-cwe-id":
            return retreiver.get_objects_by_id(filter_value, "cwe")
        case "cve-id":
            return retreiver.retrieve_object_by_id(filter_value, "cve")
        case "cpe-id":
            return retreiver.retrieve_object_by_id(filter_value, "cpe")
        case "location":
            return retreiver.get_location_objects(filter_value)
        case "location-with-regions":
            locations = retreiver.get_location_bundle(filter_value)
            locations.sort(key=lambda x: int(x.get('country') == filter_value), reverse=True)
            return locations

        ### ATT&CK by Name
        case "mitre-attack-enterprise-name":
            return retreiver.get_objects_by_name(filter_value, "attack-enterprise")
        case "mitre-attack-mobile-name":
            return retreiver.get_objects_by_name(filter_value, "attack-mobile")
        case "mitre-attack-ics-name":
            return retreiver.get_objects_by_name(filter_value, "attack-ics")

        ### ATT&CK by Alias
        case "mitre-attack-enterprise-aliases":
            return retreiver.get_objects_by_alias(filter_value, "attack-enterprise")
        case "mitre-attack-mobile-aliases":
            return retreiver.get_objects_by_alias(filter_value, "attack-mobile")
        case "mitre-attack-ics-aliases":
            return retreiver.get_objects_by_alias(filter_value, "attack-ics")
        
        ### Sector
        case 'sector-alias':
            return retreiver.get_objects_by_alias(filter_value, 'sector')
        case 'sector-name':
            return retreiver.get_objects_by_name(filter_value, 'sector')
        
        ### F3
        case "f3-name":
            return retreiver.get_objects_by_name(filter_value, 'mitre-f3')
        case "f3-id":
            return retreiver.get_objects_by_id(filter_value, 'mitre-f3')
        
        ### D3FEND
        case "d3fend-name":
            return retreiver.get_objects_by_name(filter_value, 'd3fend')
        case "d3fend-id":
            return retreiver.get_objects_by_id(filter_value, 'd3fend')


        ### OTHERS by Name
        case "mitre-capec-name":
            return retreiver.get_objects_by_name(filter_value, "capec")
        case "mitre-cwe-name":
            return retreiver.get_objects_by_name(filter_value, "cwe")
        case "mitre-atlas-name":
            return retreiver.get_objects_by_name(filter_value, "atlas")
        case "disarm-name":
            return retreiver.get_objects_by_name(
                filter_value, "disarm", disarm_version="1.6"
            )
        case _:
            raise UnsupportedRemoteExtraction(
                f"pair {(host, knowledge_base)=} not implemented"
            )


def retrieve_stix_objects(stix_mapping: str, filter_value, host=None, *, enterprise_attack_cache=None):
    knowledge_base = stix_mapping
    if not host:
        host, _, knowledge_base = stix_mapping.partition("-")
    if enterprise_attack_cache is not None and (host, knowledge_base) != (
        "ctibutler", "mitre-attack-enterprise-id",
    ):
        enterprise_attack_cache = None
    if enterprise_attack_cache is not None:
        canonical_id = canonical_enterprise_attack_id(filter_value)
        if canonical_id in enterprise_attack_cache:
            return enterprise_attack_cache[canonical_id]
    try:
        objects = _retrieve_stix_objects(host, knowledge_base, filter_value)
        if not objects:
            raise MinorException(f"{host} returned no data")
        if len(objects)> 15:
            raise MinorException(f"{host} returned too much data ({len(objects)})")
        if enterprise_attack_cache is not None and len(enterprise_attack_cache) < 256:
            enterprise_attack_cache[canonical_id] = objects
        return objects
    except UnsupportedRemoteExtraction:
        return None


def prefetch_cve_objects(values):
    """Return checked CVEs, with None for identifiers absent from a complete page."""
    identifiers = list(dict.fromkeys(
        value for value in values
        if isinstance(value, str) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", value)
    ))
    objects = {}
    if len(identifiers) < MIN_CVES_FOR_PREFETCH:
        return objects

    try:
        retriever = STIXObjectRetriever("vulmatch")
        with retriever.session:
            for start in range(0, len(identifiers), CVE_LOOKUP_BATCH_SIZE):
                batch = identifiers[start:start + CVE_LOOKUP_BATCH_SIZE]
                resolved = retriever.get_cve_objects(batch)
                objects.update({identifier: resolved.get(identifier) for identifier in batch})
    except (requests.RequestException, KeyError, TypeError, ValueError) as error:
        raise VulmatchBatchError("Vulmatch catalog lookup failed") from error
    return objects
