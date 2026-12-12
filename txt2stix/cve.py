import re
from uuid import uuid5

from requests import HTTPError

from .common import UUID_NAMESPACE, MinorException
from .retriever import retrieve_stix_objects


CVE_MAPPING = "vulmatch-cve-id"


def normalize_cve_id(value):
    if isinstance(value, str):
        cve_id = value.strip().upper()
        if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve_id):
            return cve_id
    raise MinorException("invalid CVE ID")


def lookup_cve(cve_id):
    """Return the canonical object, or None for Vulmatch's CVE-not-found response."""
    try:
        objects = retrieve_stix_objects(CVE_MAPPING, cve_id)
    except HTTPError as exc:
        response = exc.response
        if response is not None and response.status_code == 404:
            try:
                payload = response.json()
            except ValueError:
                raise exc
            message = f"No object with cve_id = {cve_id}"
            if isinstance(payload, dict) and message in (
                payload.get("details"), payload.get("message"), payload.get("detail")
            ):
                return None
        raise

    if (
        not objects
        or len(objects) != 1
        or objects[0].get("type") != "vulnerability"
        or objects[0].get("name") != cve_id
        or not objects[0].get("id", "").startswith("vulnerability--")
    ):
        raise MinorException("unexpected Vulmatch response")
    return objects[0]


def provisional_cve(cve_id, report):
    identifier = uuid5(UUID_NAMESPACE, f"provisional-cve:{report['id']}:{cve_id}")
    vulnerability = {
        "type": "vulnerability",
        "spec_version": "2.1",
        "id": f"vulnerability--{identifier}",
        "name": cve_id,
        "created": report["created"],
        "modified": report["created"],
        "external_references": [{"source_name": "cve", "external_id": cve_id}],
        "x_txt2stix_provisional": True,
    }
    for field in ("created_by_ref", "object_marking_refs"):
        if report.get(field):
            vulnerability[field] = report[field]
    return vulnerability
