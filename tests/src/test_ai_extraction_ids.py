import pytest
from pydantic import ValidationError

from txt2stix.ai_extractor.data_models import ExtractionList


def test_ai_extraction_fills_only_missing_ids():
    finding = {
        "type": "ai_ipv4_address_only",
        "value": "203.0.113.24",
        "original_text": "observed at 203.0.113.24",
    }
    response = ExtractionList.model_validate({
        "success": True,
        "extractions": [{**finding, "id": "ai-1"}, finding],
    })
    assert [row.id for row in response.extractions] == ["ai-1", "ai-2"]
    assert response.extractions[1].original_text == finding["original_text"]
    assert "id" not in finding


def test_missing_evidence_still_fails_validation():
    with pytest.raises(ValidationError) as error:
        ExtractionList.model_validate({
            "success": True,
            "extractions": [{"type": "ai_ipv4_address_only", "value": "203.0.113.24"}],
        })
    assert [item["loc"] for item in error.value.errors()] == [
        ("extractions", 0, "original_text"),
    ]
