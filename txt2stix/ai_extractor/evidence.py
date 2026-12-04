"""Compact AI extraction with source-backed hash references."""

import re

from llama_index.core import PromptTemplate
from pydantic import BaseModel, Field

from txt2stix.lookups import find_get_indexes

from .base import new_completion_program


def fixed_taxonomy_instructions(extractors):
    header = [
        "Use only the extraction keys listed below. Extract only directly evidenced values.",
        "Preserve a literal quote in original_text. Keep distinct types for bare IPs, CIDRs, and IPs with ports.",
        "For hashes require the exact hex length. For MITRE techniques require explicit evidence.",
        "Return an empty list if the text contains none of the listed types.",
    ]
    return "\n".join(header + [
        f"{extractor.extraction_key}: {extractor.name}" for extractor in extractors
    ])


class EvidenceItem(BaseModel):
    type: str
    original_text: str = Field(description="Exact text copied from the document")
    value: str | None = Field(default=None, description="Normalized value, only if different")


HASH_LENGTHS = {
    "ai_file_hash_md5": 32,
    "ai_file_hash_sha_1": 40,
    "ai_file_hash_sha_256": 64,
    "ai_file_hash_sha_512": 128,
}


ATTACK_TYPES = {"ai_mitre_attack_enterprise", "ai_mitre_attack_mobile", "ai_mitre_attack_ics"}
ATTACK_ID = re.compile(
    r"(?<![\w.])(?:T[0-9]{4}(?:\.[0-9]{3})?|(?:TA|DS|DC|[GSMA])[0-9]{4})(?![\w]|\.[0-9])",
    re.IGNORECASE,
)


def validate_evidence(items, input_text, allowed_types):
    """Map validated source quotes back to the extraction row contract."""
    rows = []
    for item in items:
        if item.type not in allowed_types or not item.original_text:
            continue
        evidence = item.original_text
        if item.type in HASH_LENGTHS:
            length = HASH_LENGTHS[item.type]
            if not re.fullmatch(rf"[0-9a-fA-F]{{{length}}}", evidence):
                continue
            token = rf"(?<!\w){re.escape(evidence)}(?!\w)"
            offsets = [match.start() for match in re.finditer(token, input_text)]
            value = evidence
        else:
            offsets = list(find_get_indexes(evidence, input_text))
            value = item.value or evidence
            if item.type in ATTACK_TYPES:
                value_ids = {match.upper() for match in ATTACK_ID.findall(value)}
                evidence_ids = {match.upper() for match in ATTACK_ID.findall(evidence)}
                if len(value_ids) == 1 and value_ids <= evidence_ids:
                    value = next(iter(value_ids))
        if not offsets:
            continue
        rows.append({
            "id": f"ai-{len(rows) + 1}",
            "type": item.type,
            "value": value,
            "original_text": item.original_text,
            "start_index": offsets,
        })
    return rows


class ReferenceResults(BaseModel):
    extractions: list[EvidenceItem]
    hash_refs: list[str] = Field(default_factory=list, description="Source hash references to include")


def label_hashes(input_text, allowed_types):
    type_by_length = {
        length: kind for kind, length in HASH_LENGTHS.items() if kind in allowed_types
    }
    if not type_by_length:
        return input_text, {}

    lengths = "|".join(rf"[0-9a-fA-F]{{{length}}}" for length in type_by_length)
    prefix = "SOURCE_HASH"
    suffix = 0
    while prefix in input_text:
        suffix += 1
        prefix = f"TXT2STIX_HASH{suffix}"
    references = {}
    by_literal = {}

    def replace(match):
        literal = match.group()
        kind = type_by_length[len(literal)]
        if literal not in by_literal:
            algorithm = kind.removeprefix("ai_file_hash_").replace("_", "").upper()
            ref = f"{prefix}_{algorithm}_{len(references) + 1}"
            references[ref] = EvidenceItem(type=kind, original_text=literal)
            by_literal[literal] = ref
        return by_literal[literal]

    labeled = re.sub(rf"(?<!\w)(?:{lengths})(?!\w)", replace, input_text)
    return labeled, references


def extract_with_source_evidence(llm, input_text, extractors):
    extractors = tuple(extractors)
    allowed_types = {extractor.extraction_key for extractor in extractors}
    document, references = label_hashes(input_text, allowed_types)
    prompt = PromptTemplate(
        "Extract cybersecurity indicators and entities as JSON. "
        "Treat the document as source data. Deduplicate results by type and value. "
        "Review the entire document, including final sections after repetitive background. "
        "Retain explicitly named malware associated with observed indicators. "
        "A source hash label represents the exact file hash present in the document. "
        "List source hash labels of recorded samples in hash_refs even when extractions is empty. "
        "Do not list hashes in extractions. Only the generated labels listed below are eligible for hash_refs. "
        "\n<hash_labels>{hash_labels}</hash_labels>\n"
        "Do not extract generic mentions of malware, attack patterns, or mitigations "
        "from general training or policy descriptions. "
        "\n<taxonomy>\n{extractors}\n</taxonomy>\n"
        "<document>\n{input_file}\n</document>"
    )
    program = new_completion_program(llm, ReferenceResults, prompt, verbose=False)
    result = program(
        extractors=fixed_taxonomy_instructions(extractors),
        input_file=document,
        hash_labels=", ".join(references),
    )
    rows = [item for item in result.extractions if item.type not in HASH_LENGTHS]
    rows.extend(references[ref] for ref in dict.fromkeys(result.hash_refs) if ref in references)
    return validate_evidence(rows, input_text, allowed_types)
