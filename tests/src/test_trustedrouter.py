import json

import httpx
import pytest

from txt2stix.ai_extractor import AIProviderInitializationError, parse_model
from txt2stix.ai_extractor.trustedrouter import TrustedRouterExtractor


def test_request_goes_to_trustedrouter_with_its_own_key(monkeypatch):
    monkeypatch.setenv("TRUSTEDROUTER_API_KEY", "trustedrouter-fixture")
    monkeypatch.setenv("OPENAI_API_KEY", "openai-fixture")
    monkeypatch.setenv("OPENAI_API_BASE", "https://openai.invalid/v1")
    monkeypatch.delenv("TEMPERATURE", raising=False)
    requests = []

    def completion(request):
        requests.append(request)
        return httpx.Response(200, json={
            "id": "fixture-response-id",
            "object": "chat.completion",
            "created": 1,
            "model": "anthropic/claude-sonnet-4.6",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "fixture completion"},
                "finish_reason": "stop",
            }],
        })

    with httpx.Client(transport=httpx.MockTransport(completion)) as client:
        extractor = TrustedRouterExtractor(model="anthropic/claude-sonnet-4.6", http_client=client)
        assert extractor.llm.complete("fixture document").text == "fixture completion"

    [request] = requests
    assert str(request.url) == "https://api.trustedrouter.com/v1/chat/completions"
    assert request.headers["Authorization"] == "Bearer trustedrouter-fixture"
    assert request.headers["X-Title"] == "txt2stix"
    body = json.loads(request.content)
    assert body["model"] == "anthropic/claude-sonnet-4.6"
    assert body["temperature"] == 0.0


def test_parse_model_uses_the_default_or_the_given_model(monkeypatch):
    monkeypatch.setenv("TRUSTEDROUTER_API_KEY", "trustedrouter-fixture")
    assert str(parse_model("trustedrouter")) == "trustedrouter:deepseek/deepseek-v4-flash"
    assert str(parse_model("trustedrouter:z-ai/glm-5.4")) == "trustedrouter:z-ai/glm-5.4"


def test_missing_key_does_not_fall_back_to_the_openai_key(monkeypatch):
    monkeypatch.delenv("TRUSTEDROUTER_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "openai-fixture")
    with pytest.raises(AIProviderInitializationError) as error:
        parse_model("trustedrouter")
    assert "TRUSTEDROUTER_API_KEY" in str(error.value.original_exception)
