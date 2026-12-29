from functools import lru_cache
import json
import uuid
import yaml
from .common import FatalException, NamedDict
from .extractions import Extractor

import yaml, re
import csv
from pathlib import Path


ENTERPRISE_ATTACK_ID_LOOKUP = "mitre_attack_enterprise_id_v18_0.txt"
ENTERPRISE_ATTACK_REVOKED_IDS = "mitre_attack_enterprise_revoked_ids_v18_0.json"
ASCII_REGEX_EQUIVALENTS = str.maketrans("İıſK", "iisk")


# These bare words in the generated lists are ordinary vocabulary. Require
# an explicit catalog ID instead of inferring a framework object from them.
GENERIC_CATALOG_NAMES = {
    "ctibutler-mitre-atlas-name": {"data", "model"},
    "ctibutler-disarm-name": {"content", "none"},
}


def generic_catalog_name(mapping, term):
    return mapping in GENERIC_CATALOG_NAMES and term.strip().casefold() in GENERIC_CATALOG_NAMES[mapping]


@lru_cache(maxsize=8)
def load_enterprise_attack_revoked_ids(lookup_dir: Path) -> dict[str, str]:
    mapping_path = lookup_dir / ENTERPRISE_ATTACK_REVOKED_IDS
    try:
        return json.loads(mapping_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def load_lookup(extractor):
    if extractor.terms:
        return extractor.terms
    lookup_path = Path(extractor.file)
    extractor.terms = set(lookup_path.read_text().splitlines())
    if lookup_path.name == ENTERPRISE_ATTACK_ID_LOOKUP:
        extractor.terms.update(load_enterprise_attack_revoked_ids(lookup_path.parent))
    return extractor.terms

def find_all(extractor, input_str, start_id=0):
    retval = {}
    for term in extractor.terms:
        if generic_catalog_name(extractor.stix_mapping, term):
            continue
        indexes = find_get_indexes_re(term, input_str)
        observed = {"value": term, "start_index":[], "stix_mapping": extractor.stix_mapping, "type": extractor.slug}
        for index in indexes:
            observed["start_index"].append(index)
        if observed.get("start_index"):
            retval[f"extraction_{start_id+len(retval)}"] = observed
    return retval


def merge_lookups(extractors: list[Extractor]) -> list[tuple[str, str, str]]:
    retval = []
    for ex in extractors:
        load_lookup(ex)
        retval.extend([(term, ex.stix_mapping, ex.slug) for term in ex.terms])
    return sorted(retval, key=lambda kv: len(kv[0]), reverse=True)

def extract_all(extractors, input_str):
    terms_ex:list[tuple[str, str, str]] = merge_lookups(extractors)
    seen_indexes = set()
    retval = []
    # Include Unicode equivalents of ASCII letters in the prefilter. The original
    # regular expression still verifies spelling, boundaries and match positions.
    comparable_text = (
        input_str if input_str.isascii() else input_str.translate(ASCII_REGEX_EQUIVALENTS)
    ).lower()
    for term, stix_mapping, slug in terms_ex:
        if term.isascii() and term.lower() not in comparable_text:
            continue
        if generic_catalog_name(stix_mapping, term):
            continue
        indexes = set(find_get_indexes_re(term, input_str))
        difference = list(indexes.difference(seen_indexes))
        seen_indexes.update(difference)
        if difference:
            retval.append({"value": term, "start_index":difference, "stix_mapping": stix_mapping, "type": slug})
    return retval

def find_get_indexes(term, input_str):
    idx = -1
    while True:
        idx = input_str.find(term, idx+1)
        if idx == -1:
            break
        yield idx

def find_get_indexes_re(term, input_str):
    input_str = " "+input_str+" "
    re_i = re.escape(term)
    rexp = []
    for right in [r"\s", r"\.", r",", r"!\s"]:
        rexp.append(r"\s"+ "(" + re_i +")" +right)
    for open, close in ['""', "[]", "()", "``", "''",]:
        rexp.append(re.escape(open)+ "(" + re_i +")" + re.escape(close))
    rexp = "|".join(rexp)
    r = re.compile(rexp, flags=re.IGNORECASE)
    for match in r.finditer(input_str):
        left, right = match.span()
        yield left
