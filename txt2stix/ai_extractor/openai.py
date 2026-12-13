   
import json
import logging
import os
from txt2stix.ai_extractor import prompts
from txt2stix.ai_extractor.base import BaseAIExtractor
from .usage import add_usage_logging
from .usage_stage import provider_usage_stage
from llama_index.llms.openai import OpenAI


class OpenAIExtractor(BaseAIExtractor, provider="openai"):
    def __init__(self, **kwargs) -> None:
        if kwargs.get("model") == "gpt-6-luna":
            from llama_index.llms.openai_like import OpenAILike

            kwargs.setdefault("temperature", 1.0)
            kwargs.setdefault("additional_kwargs", {"reasoning_effort": "none"})
            self.content_check_template = prompts.LUNA_CONTENT_CHECKER_WITH_SUMMARY_TEMPL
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
        add_usage_logging(self.llm, self.provider)
        super().__init__()

    def extract_objects(self, input_text, extractors):
        if (
            self.llm.model == "gpt-6-luna"
            and os.environ.get("TXT2STIX_LUNA_SOURCE_EVIDENCE") == "true"
        ):
            from .evidence import extract_with_source_evidence

            with provider_usage_stage("entities"):
                return extract_with_source_evidence(self.llm, input_text, extractors)
        return super().extract_objects(input_text, extractors)

    def extract_relationships(self, input_text, extractions, relationship_types):
        if self.llm.model == "gpt-6-luna" and isinstance(extractions, list):
            extractions = json.dumps(extractions, ensure_ascii=False, separators=(",", ":"))
        return super().extract_relationships(input_text, extractions, relationship_types)

    def count_tokens(self, text):
        try:
            return len(self.llm._tokenizer.encode(text))
        except Exception as e:
            logging.warning(e)
            return super().count_tokens(text)
    
