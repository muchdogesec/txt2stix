import logging
from typing import Type


from txt2stix.ai_extractor import prompts
from txt2stix.ai_extractor.data_models import AttackFlowList, DescribesIncident, ExtractionList, RelationshipList

from txt2stix.ai_extractor.usage_stage import provider_usage_stage
from txt2stix.lookups import find_get_indexes

def new_completion_program(llm, output_model, prompt, verbose=True):
    from llama_index.core.program import LLMTextCompletionProgram
    from .utils import ParserWithLogging
    return LLMTextCompletionProgram.from_defaults(
        output_parser=ParserWithLogging(output_model),
        prompt=prompt,
        verbose=verbose,
        llm=llm,
    )

_ai_extractor_registry: dict[str, 'Type[BaseAIExtractor]'] = {}


class _LazyPrompt:
    def __init__(self, name):
        self.name = name

    def __get__(self, instance, owner=None):
        return getattr(prompts, self.name)


def __getattr__(name):
    # Preserve the previously re-exported prompt constants.
    if name in prompts.__all__:
        return getattr(prompts, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class BaseAIExtractor():
    system_prompt = prompts.DEFAULT_SYSTEM_PROMPT

    extraction_template = _LazyPrompt("DEFAULT_EXTRACTION_TEMPL")

    relationship_template = _LazyPrompt("DEFAULT_RELATIONSHIP_TEMPL")

    content_check_template = _LazyPrompt("DEFAULT_CONTENT_CHECKER_WITH_SUMMARY_TEMPL")

    def _get_extraction_program(self):
        return new_completion_program(
            output_model=ExtractionList,
            prompt=self.extraction_template,
            verbose=True,
            llm=self.llm,
        )

    def _get_relationship_program(self):
        return new_completion_program(
            output_model=RelationshipList,
            prompt=self.relationship_template,
            verbose=True,
            llm=self.llm,
        )

    def _get_content_checker_program(self):
        return new_completion_program(
            output_model=DescribesIncident,
            prompt=self.content_check_template,
            verbose=True,
            llm=self.llm,
        )

    @provider_usage_stage("content_check")
    def check_content(self, text) -> DescribesIncident:
        return self._get_content_checker_program()(context_str=text)

    def _get_attack_flow_program(self):
        return new_completion_program(
            output_model=AttackFlowList,
            prompt=prompts.ATTACK_FLOW_PROMPT_TEMPL,
            verbose=True,
            llm=self.llm,
        )

    @provider_usage_stage("attack_flow")
    def extract_attack_flow(self, input_text, techniques) -> AttackFlowList:
        extracted_techniques = []
        for t in techniques.values():
            extracted_techniques.append(
                dict(
                    id=t["id"],
                    name=t["name"],
                    possible_tactics=list(t["possible_tactics"]),
                    platforms=t.get("platforms", []),
                )
            )
        return self._get_attack_flow_program()(document=input_text, extracted_techniques=extracted_techniques)

    @provider_usage_stage("relationships")
    def extract_relationships(self, input_text, extractions, relationship_types: list[str]) -> RelationshipList:
        result = self._get_relationship_program()(
            relationship_types=relationship_types, input_file=input_text, extractions=extractions,
        )
        result.relationships = [
            relationship for relationship in result.relationships
            if relationship.source_ref != relationship.target_ref
        ]
        return result

    @provider_usage_stage("entities")
    def extract_objects(self, input_text: str, extractors) -> ExtractionList:
        from .utils import get_extractors_str
        extraction_list: ExtractionList = self._get_extraction_program()(extractors=get_extractors_str(extractors), input_file=input_text)
        for extract in extraction_list.extractions:
            extract.start_index = list(find_get_indexes(extract.original_text, input_text))

        return extraction_list.model_dump().get('extractions', [])

    def __init__(self, *args, **kwargs) -> None:
        pass

    def count_tokens(self, input_text):
        from llama_index.core.utils import get_tokenizer
        logging.info("unsupported model `%s`, estimating using llama-index's default tokenizer", self.extractor_name)
        return len(get_tokenizer()(input_text))

    def __init_subclass__(cls, /, provider, register=True, **kwargs):
        super().__init_subclass__(**kwargs)
        if register:
            cls.provider = provider
            _ai_extractor_registry[provider] = cls

    @property
    def extractor_name(self):
        return f"{self.provider}:{self.llm.model}"

    def __hash__(self):
        return hash(self.extractor_name)
    
    def check_credential(self):
        try:
            return "authorized" if self._check_credential() else "unauthorized"
        except Exception:
            return "unknown"
        
    def _check_credential(self):
        self.llm.complete("say 'hi'")
        return True
    
    def __str__(self):
        return self.extractor_name
