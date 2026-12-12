import re
from uuid import uuid5

from .common import UUID_NAMESPACE, MinorException
from .retriever import STIXObjectRetriever


CVE_MAPPING = "vulmatch-cve-id"


def normalize_cve_id(value):
    if isinstance(value, str):
        cve_id = value.strip().upper()
        if re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve_id):
            return cve_id
    raise MinorException("invalid CVE ID")


def lookup_cve(cve_id):
    """Resolve an exact CVE through the same validated catalog page as batch lookups."""
    cve_id = normalize_cve_id(cve_id)
    retriever = STIXObjectRetriever("vulmatch")
    with retriever.session:
        vulnerability = retriever.get_cve_objects([cve_id]).get(cve_id)
    if vulnerability is not None and not vulnerability.get("id", "").startswith("vulnerability--"):
        raise MinorException("unexpected Vulmatch response")
    return vulnerability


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
