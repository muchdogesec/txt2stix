import json
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from llama_index.core.callbacks import CBEventType, EventPayload

from txt2stix.ai_extractor import prompts
from txt2stix.ai_extractor.data_models import RelationshipList
from txt2stix.ai_extractor.openai import OpenAIExtractor
from txt2stix.ai_extractor.usage import collect_provider_usage


@pytest.mark.parametrize(("provider", "model"), [
    ("openai", "gpt-4o-mini"),
    ("openai", "gpt-6-luna"),
    ("openrouter", "openai/gpt-4o-mini"),
])
@pytest.mark.parametrize("stage", [None, "content_check"])
@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("collect", [False, True])
def test_logs_one_provider_usage_record_without_content(
    provider, model, enabled, collect, stage, monkeypatch, caplog,
):
    monkeypatch.setenv("TXT2STIX_LOG_PROVIDER_USAGE", str(enabled).lower())
    extractor_class = OpenAIExtractor
    if provider == "openrouter":
        pytest.importorskip("llama_index.llms.openrouter")
        from txt2stix.ai_extractor.openrouter import OpenRouterExtractor

        extractor_class = OpenRouterExtractor

    def completion(request):
        assert request.url.path.endswith("/chat/completions")
        return httpx.Response(
            200,
            json={
                "id": "fixture-response-id",
                "object": "chat.completion",
                "created": 1,
                "model": model,
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "fixture completion"},
                    "finish_reason": "stop",
                }],
                "usage": {
                    "prompt_tokens": 34,
                    "completion_tokens": 8,
                    "total_tokens": 42,
                    "prompt_tokens_details": {"cached_tokens": 6},
                },
            },
        )

    caplog.set_level("INFO", logger="txt2stix.ai_extractor.usage")
    captured = []
    with httpx.Client(transport=httpx.MockTransport(completion)) as client:
        with collect_provider_usage(captured.append if collect else None):
            extractor = extractor_class(model=model, api_key="fixture", http_client=client)
        outside_scope = extractor_class(model=model, api_key="fixture", http_client=client)
        assert len(outside_scope.llm.callback_manager.handlers) == int(enabled)
        if model == "gpt-6-luna":
            assert extractor.content_check_template is prompts.LUNA_CONTENT_CHECKER_WITH_SUMMARY_TEMPL
        else:
            assert extractor.content_check_template is prompts.DEFAULT_CONTENT_CHECKER_WITH_SUMMARY_TEMPL
        if stage == "content_check":
            monkeypatch.setattr(
                extractor, "_get_content_checker_program",
                lambda: lambda context_str: extractor.llm.complete(context_str),
            )
            response = extractor.check_content("fixture document")
        else:
            response = extractor.llm.complete("fixture document")
        assert response.text == "fixture completion"
        if enabled or collect:
            extractor.llm.callback_manager.on_event_end(
                CBEventType.LLM,
                payload={EventPayload.RESPONSE: SimpleNamespace(raw=response.raw)},
            )
    records = [
        json.loads(record.message.removeprefix("provider_usage "))
        for record in caplog.records
        if record.message.startswith("provider_usage ")
    ]
    expected = [{
        "provider": provider,
        "model": model,
        "input_tokens": 34,
        "output_tokens": 8,
        "cached_input_tokens": 6,
    }]
    expected_logs = [dict(expected[0], stage=stage)] if stage else expected
    assert records == (expected_logs if enabled else [])
    assert captured == (expected if collect else [])

@pytest.mark.parametrize("model", ["gpt-6-luna", "gpt-4o-mini"])
def test_relationship_payload_preserves_extraction_fields(model, monkeypatch):
    extractor = OpenAIExtractor(model=model, api_key="fixture")
    response = RelationshipList(success=True, relationships=[])
    program = Mock(return_value=response)
    monkeypatch.setattr(extractor, "_get_relationship_program", lambda: program)
    extractions = [
        {"id": "ex-0", "type": "domain", "value": "a.example", "start_index": [8, 99]},
        {"id": "ex-1", "type": "tool", "value": "réseau", "original_text": "réseau"},
    ]
    expected = [row.copy() for row in extractions]

    assert extractor.extract_relationships("report", extractions, ["uses"]) is response

    supplied = program.call_args.kwargs["extractions"]
    if model == "gpt-6-luna":
        assert supplied == json.dumps(expected, ensure_ascii=False, separators=(",", ":"))
        assert json.loads(supplied) == expected
    else:
        assert supplied is extractions
    assert extractions == expected


def test_attack_flow_inputs_include_platforms_without_requiring_metadata(monkeypatch):
    extractor = OpenAIExtractor(model="gpt-6-luna", api_key="fixture")
    program = Mock()
    monkeypatch.setattr(extractor, "_get_attack_flow_program", lambda: program)

    result = extractor.extract_attack_flow("report", {
        "T1556.004": {
            "id": "T1556.004",
            "name": "Network Device Authentication",
            "possible_tactics": {"credential-access": "TA0006"},
            "platforms": ["Network Devices"],
        },
        "T1195.002": {
            "id": "T1195.002",
            "name": "Compromise Software Supply Chain",
            "possible_tactics": {"initial-access": "TA0001"},
        },
    })

    assert result is program.return_value
    program.assert_called_once_with(document="report", extracted_techniques=[
        {"id": "T1556.004", "name": "Network Device Authentication",
         "possible_tactics": ["credential-access"], "platforms": ["Network Devices"]},
        {"id": "T1195.002", "name": "Compromise Software Supply Chain",
         "possible_tactics": ["initial-access"], "platforms": []},
    ])
