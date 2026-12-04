from unittest.mock import MagicMock

import pytest

from txt2stix.txt2stix import run_txt2stix


@pytest.mark.parametrize("strict", [False, True])
def test_ai_provider_failure_can_fail_the_run(strict):
    adapter = MagicMock(extractor_name="example:model")
    adapter.count_tokens.return_value = 5
    adapter.extract_objects.side_effect = RuntimeError("provider unavailable")
    options = dict(ai_settings_extractions=[adapter], strict=strict)
    arguments = (MagicMock(), "Example report.", {"ai": {"example": object()}})

    if strict:
        with pytest.raises(RuntimeError, match="provider unavailable"):
            run_txt2stix(*arguments, **options)
    else:
        assert run_txt2stix(*arguments, **options).extractions == {}


def test_successful_empty_ai_extraction_is_valid_in_strict_mode():
    adapter = MagicMock(extractor_name="example:model")
    adapter.count_tokens.return_value = 5
    adapter.extract_objects.return_value = []
    result = run_txt2stix(
        MagicMock(),
        "Example report.",
        {"ai": {"example": object()}},
        ai_settings_extractions=[adapter],
        strict=True,
    )

    assert result.extractions == {"ai-example:model": []}
