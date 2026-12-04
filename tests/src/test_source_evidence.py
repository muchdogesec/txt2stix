from types import SimpleNamespace
from unittest.mock import patch

from txt2stix.ai_extractor.base import BaseAIExtractor
from txt2stix.ai_extractor.evidence import EvidenceItem, ReferenceResults
from txt2stix.ai_extractor.openai import OpenAIExtractor


def test_luna_source_evidence_restores_exact_hash_and_attack_id(monkeypatch):
    monkeypatch.setenv("TXT2STIX_LUNA_SOURCE_EVIDENCE", "true")
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic")
    digest = "aB" * 32
    source = f"SOURCE_HASH and TXT2STIX_HASH1 appear here. Sample {digest}, again {digest}. PowerShell (T1059.001)."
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
            EvidenceItem(type="ai_mitre_attack_enterprise", original_text="missing evidence"),
            EvidenceItem(type="ai_malware", original_text="PowerShell"),
        ],
        hash_refs=["TXT2STIX_HASH2_SHA256_1", "unknown", "TXT2STIX_HASH2_SHA256_1"],
    )
    def respond(**kwargs):
        assert kwargs["hash_labels"] == "TXT2STIX_HASH2_SHA256_1"
        assert digest not in kwargs["input_file"]
        return result

    with patch("txt2stix.ai_extractor.evidence.new_completion_program", return_value=respond):
        rows = adapter.extract_objects(source, extractors)

    assert [row["value"] for row in rows] == ["T1059.001", digest]
    assert rows[1]["start_index"] == [source.index(digest), source.rindex(digest)]
    assert [row["id"] for row in rows] == ["ai-1", "ai-2"]


def test_luna_uses_existing_extraction_by_default(monkeypatch):
    monkeypatch.delenv("TXT2STIX_LUNA_SOURCE_EVIDENCE", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic")
    adapter = OpenAIExtractor(model="gpt-6-luna")

    with patch.object(BaseAIExtractor, "extract_objects", return_value=[]) as existing:
        assert adapter.extract_objects("source", []) == []
    existing.assert_called_once_with("source", [])
