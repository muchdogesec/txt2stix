from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from pydantic import ValidationError

from txt2stix.ai_extractor.base import BaseAIExtractor
from txt2stix.ai_extractor.evidence import (
    EvidenceItem, HexReference, ReferenceResults, extract_with_source_evidence,
)
from txt2stix.ai_extractor.openai import OpenAIExtractor


def test_luna_source_evidence_restores_exact_hash_and_attack_id(monkeypatch):
    monkeypatch.setenv("TXT2STIX_LUNA_SOURCE_EVIDENCE", "true")
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic")
    digest = "aB" * 32
    observed_behavior = "Audit confirmed the process used the Windows command shell."
    source = (
        f"SOURCE_HEX and TXT2STIX_HEX1 appear here. Sample {digest}, again {digest}. "
        f"PowerShell (T1059.001). {observed_behavior}"
    )
    extractors = [
        SimpleNamespace(extraction_key="ai_file_hash_sha_256", name="SHA-256"),
        SimpleNamespace(extraction_key="ai_mitre_attack_enterprise", name="MITRE ATT&CK Enterprise"),
    ]
    adapter = OpenAIExtractor(model="gpt-6-luna")
    result = ReferenceResults(
        extractions=[
            EvidenceItem(
                type="ai_mitre_attack_enterprise",
                original_text="PowerShell (T1059.001)",
                value="PowerShell (t1059.001)",
            ),
            EvidenceItem(
                type="ai_mitre_attack_enterprise",
                original_text=observed_behavior,
                value="T1059.003",
            ),
            EvidenceItem(type="ai_mitre_attack_enterprise", original_text=observed_behavior),
            EvidenceItem(
                type="ai_mitre_attack_enterprise",
                original_text=observed_behavior,
                value="PowerShell (T1059.001)",
            ),
            EvidenceItem(type="ai_mitre_attack_enterprise", original_text="missing evidence"),
            EvidenceItem(type="ai_malware", original_text="PowerShell"),
        ],
        hex_refs=[
            HexReference(label=label, type="ai_file_hash_sha_256")
            for label in ("TXT2STIX_HEX2_64_1", "unknown", "TXT2STIX_HEX2_64_1")
        ],
    )
    def respond(**kwargs):
        assert kwargs["hex_labels"] == "TXT2STIX_HEX2_64_1"
        assert digest not in kwargs["input_file"]
        assert "even if the identifier is absent" in kwargs["extractors"]
        return result

    with patch("txt2stix.ai_extractor.evidence.new_completion_program", return_value=respond):
        rows = adapter.extract_objects(source, extractors)

    assert [row["value"] for row in rows] == ["T1059.001", "T1059.003", digest]
    assert rows[2]["start_index"] == [source.index(digest), source.rindex(digest)]
    assert [row["id"] for row in rows] == ["ai-1", "ai-2", "ai-3"]


def test_luna_uses_existing_extraction_by_default(monkeypatch):
    monkeypatch.delenv("TXT2STIX_LUNA_SOURCE_EVIDENCE", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic")
    adapter = OpenAIExtractor(model="gpt-6-luna")

    with patch.object(BaseAIExtractor, "extract_objects", return_value=[]) as existing:
        assert adapter.extract_objects("source", []) == []
    existing.assert_called_once_with("source", [])


def test_equal_length_literals_keep_the_type_supported_by_context(monkeypatch):
    monkeypatch.setenv("TXT2STIX_LUNA_SOURCE_EVIDENCE", "true")
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic")
    transaction, digest = "4a" * 32, "5B" * 32
    url = f"https://example.test/transaction/{transaction}"
    source = f"Bitcoin transaction {url}. File SHA-256: {digest}."
    kinds = ("ai_cryptocurrency_btc_wallet_transaction", "ai_file_hash_sha_256", "ai_url")
    extractors = [SimpleNamespace(extraction_key=kind, name=kind) for kind in kinds]
    adapter = OpenAIExtractor(model="gpt-6-luna")

    def respond(**kwargs):
        assert kwargs["hex_labels"] == "SOURCE_HEX_64_1, SOURCE_HEX_64_2"
        assert "/transaction/SOURCE_HEX_64_1" in kwargs["input_file"]
        return ReferenceResults(
            extractions=[
                EvidenceItem(type="ai_url", original_text="https://example.test/transaction/SOURCE_HEX_64_1"),
            ],
            hex_refs=[
                HexReference(label="SOURCE_HEX_64_1", type=kinds[0]),
                HexReference(label="SOURCE_HEX_64_2", type=kinds[1]),
                HexReference(label="SOURCE_HEX_64_1", type="ai_file_hash_md5"),
                HexReference(label="SOURCE_HEX_64_2", type=kinds[2]),
            ],
        )

    with patch("txt2stix.ai_extractor.evidence.new_completion_program", return_value=respond):
        rows = adapter.extract_objects(source, extractors)

    assert [(row["type"], row["value"]) for row in rows] == [
        ("ai_url", url),
        (kinds[0], transaction),
        (kinds[1], digest),
    ]
    assert [row["start_index"] for row in rows] == [
        [source.index(url)], [source.index(transaction)], [source.index(digest)],
    ]


def test_source_evidence_retries_invalid_schema_once_and_validates_source():
    extractor = SimpleNamespace(extraction_key="ai_url", name="URL")
    literal = "https://example.test/reference"
    with pytest.raises(ValidationError) as invalid:
        ReferenceResults.model_validate({"extractions": None})
    result = ReferenceResults(extractions=[
        EvidenceItem(type="ai_url", original_text=literal),
        EvidenceItem(type="ai_url", original_text="https://example.test/absent"),
    ])
    program = Mock(side_effect=[invalid.value, result])
    with patch("txt2stix.ai_extractor.evidence.new_completion_program", return_value=program):
        rows = extract_with_source_evidence(None, f"Reference: {literal}", [extractor])

    assert [row["value"] for row in rows] == [literal]
    assert program.call_count == 2
    assert program.call_args_list[0].kwargs["schema_retry_instruction"] == ""
    assert "matching the schema" in program.call_args_list[1].kwargs["schema_retry_instruction"]


def test_source_evidence_surfaces_repeated_validation_or_provider_failure():
    with pytest.raises(ValidationError) as invalid:
        ReferenceResults.model_validate({"extractions": None})
    for error, call_count in ((invalid.value, 2), (TimeoutError(), 1)):
        program = Mock(side_effect=error)
        with (
            patch("txt2stix.ai_extractor.evidence.new_completion_program", return_value=program),
            pytest.raises(type(error)),
        ):
            extract_with_source_evidence(None, "source", [])
        assert program.call_count == call_count
