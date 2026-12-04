   
import logging
import os
from txt2stix.ai_extractor.base import BaseAIExtractor
from llama_index.llms.openai import OpenAI


class OpenAIExtractor(BaseAIExtractor, provider="openai"):
    def __init__(self, **kwargs) -> None:
        if kwargs.get("model") == "gpt-6-luna":
            from llama_index.llms.openai_like import OpenAILike

            kwargs.setdefault("temperature", 1.0)
            kwargs.setdefault("additional_kwargs", {"reasoning_effort": "none"})
            self.llm = OpenAILike(
                system_prompt=self.system_prompt,
                api_base=os.environ.get("OPENAI_API_BASE") or "https://api.openai.com/v1",
                context_window=1_050_000,
                is_chat_model=True,
                timeout=300,
                **kwargs,
            )
        else:
            kwargs.setdefault("temperature", float(os.environ.get("TEMPERATURE", 0.0)))
            self.llm = OpenAI(system_prompt=self.system_prompt, timeout=300, **kwargs)
        super().__init__()

    def count_tokens(self, text):
        try:
            return len(self.llm._tokenizer.encode(text))
        except Exception as e:
            logging.warning(e)
            return super().count_tokens(text)
    
