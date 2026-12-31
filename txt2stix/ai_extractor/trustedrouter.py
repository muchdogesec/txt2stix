import logging
import os
from .base import BaseAIExtractor
from .usage import add_usage_logging
from llama_index.core.base.llms.generic_utils import get_from_param_or_env
from llama_index.llms.openai_like import OpenAILike


class TrustedRouterExtractor(BaseAIExtractor, provider="trustedrouter"):
    def __init__(self, **kwargs) -> None:
        kwargs.setdefault('temperature', float(os.environ.get('TEMPERATURE', 0.0)))
        kwargs.setdefault('model', 'deepseek/deepseek-v4-flash')
        # Without a key the OpenAI client would fall back to OPENAI_API_KEY.
        api_key = get_from_param_or_env("api_key", kwargs.pop("api_key", None), "TRUSTEDROUTER_API_KEY")
        self.llm = OpenAILike(
            system_prompt=self.system_prompt,
            api_base="https://api.trustedrouter.com/v1",
            api_key=api_key,
            default_headers={"X-Title": "txt2stix"},
            is_chat_model=True,
            timeout=300,
            **kwargs,
        )
        add_usage_logging(self.llm, self.provider)
        super().__init__()

    def count_tokens(self, text):
        try:
            return len(self.llm._tokenizer.encode(text))
        except Exception as e:
            logging.warning(e)
            return super().count_tokens(text)
