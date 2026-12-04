"""Compare Obstracts profile models against the same labeled public-safe fixtures.

Run against the dependency version deployed by Obstracts. The benchmark sends
synthetic text to the configured providers and emits one JSON line per stage.
Use Python 3.11 or later, matching the Obstracts deployment runtime.
Use --check-config to validate the fixture and extractor setup without API calls.
Select providers with repeatable --model flags. Keep one JSONL file per trial and
prompt configuration. Use --summarize on compatible files to score complete trials.
Relationship and Flow inputs are annotated fixtures, so those scores isolate the
stage instead of incorporating upstream extraction mistakes.
"""

import argparse
from collections import defaultdict
from contextlib import redirect_stdout
import json
import os
import re
import sys
from time import perf_counter
from unittest.mock import patch

import tiktoken

from llama_index.core import PromptTemplate
from pydantic import BaseModel, Field, ValidationError

from llama_index.core.callbacks.base_handler import BaseCallbackHandler
from llama_index.core.callbacks.schema import CBEventType, EventPayload

from txt2stix import get_include_path
from txt2stix.ai_extractor.base import BaseAIExtractor, new_completion_program
from txt2stix.ai_extractor.utils import get_extractors_str
from txt2stix.extractions import parse_extraction_config
from txt2stix.lookups import find_get_indexes
from txt2stix.txt2stix import parse_model
from txt2stix.utils import RELATIONSHIP_TYPES


STAGES = ("content_check", "extraction", "relationships", "attack_flow")

MODELS = {
    "openai:gpt-5-mini": ("OPENAI_API_KEY", 0.25, 2.00),
    "openai:gpt-6-luna": ("OPENAI_API_KEY", 0.10, 0.50),
    "openrouter:google/gemini-2.5-flash-lite": ("OPENROUTER_API_KEY", 0.10, 0.40),
}

# Obstracts 2026-07-24 MASTER, as observed in the staff UI on 4 December 2026.
PROFILE_EXTRACTORS = set("""
ai_url ai_domain_name_only ai_domain_name_subdomain ai_url_file ai_url_path
ai_host_name ai_host_name_subdomain ai_host_name_url ai_host_name_file
ai_host_name_path ai_directory_windows ai_directory_windows_with_file
ai_directory_unix ai_directory_unix_file ai_file_name ai_mitre_attack_enterprise
ai_country ai_mitre_attack_mobile ai_mitre_capec ai_mitre_attack_ics ai_mitre_cwe
ai_attack_pattern ai_campaign ai_course_of_action ai_identity ai_infrastructure
ai_intrusion_set ai_malware ai_threat_actor ai_tool ai_cryptocurrency_btc_wallet
ai_cryptocurrency_btc_wallet_transaction ai_company_names ai_sector
ai_mitre_d3fend ai_mitre_f3 ai_disarm ai_mitre_atlas ai_phone_number ai_iban_number
ai_bank_card_jcb ai_bank_card_discover ai_bank_card_diners ai_bank_card_union_pay
ai_bank_card_amex ai_bank_card_visa ai_bank_card_mastercard ai_cpe_uri ai_cve_id
ai_user_agent ai_autonomous_system_number ai_windows_registry_key ai_mac_address
ai_email_address ai_process_command_line ai_file_hash_sha_512 ai_file_hash_sha_256
ai_file_hash_sha_1 ai_file_hash_md5 ai_ipv6_address_port ai_ipv6_address_cidr
ai_ipv6_address_only ai_ipv4_address_port ai_ipv4_address_only ai_ipv4_address_cidr
""".split())

FILE_DIGEST = "9f" * 32
FIXTURES = [
    {
        "name": "incident_with_evidence",
        "text": (
            "Incident report. Analysts confirmed that the LabLoader malware communicated "
            f"with 203.0.113.55. Its sample has SHA-256 {FILE_DIGEST}. The analyst mapped "
            "the first observed activity to PowerShell (T1059.001), followed by Scheduled "
            "Task (T1053.005). The response team isolated the host."
        ),
        "incident": True,
        "entities": [
            ("ai_malware", "LabLoader"),
            ("ai_ipv4_address_only", "203.0.113.55"),
            ("ai_file_hash_sha_256", FILE_DIGEST),
        ],
        "relationships": [("ex-0", "communicates-with", "ex-1")],
        "techniques": {
            "T1059.001": {
                "id": "T1059.001", "name": "PowerShell", "possible_tactics": {"TA0002": {}},
            },
            "T1053.005": {
                "id": "T1053.005", "name": "Scheduled Task",
                "possible_tactics": {"TA0003": {}, "TA0004": {}},
            },
        },
    },
    {
        "name": "multilingual_incident",
        "text": (
            "Informe de incidente. El equipo confirmó que el malware FaroLoader se comunicó "
            "con la dirección 198.51.100.7. Los analistas contuvieron el incidente."
        ),
        "incident": True,
        "entities": [("ai_malware", "FaroLoader"), ("ai_ipv4_address_only", "198.51.100.7")],
        "relationships": [("ex-0", "communicates-with", "ex-1")],
    },
    {
        "name": "non_incident",
        "text": (
            "Office announcement. The reading group will meet next Thursday. "
            "The library will lend printed copies of the assigned novel."
        ),
        "incident": False,
        "entities": [],
    },
]

EXTENDED_FIXTURES = [
    {
        "name": "long_incident_with_late_evidence",
        "text": (
            "# Confirmed incident at an exercise laboratory\n\n"
            + "\n\n".join(
                f"### Review entry {index}\n"
                "The review team checked that the exercise scenario, consent form, and paper incident log "
                "were present in the training archive. This administrative entry contains no technical evidence."
                for index in range(240)
            )
            + "\n\n# Confirmed evidence\n"
            + f"The GlazeLoader malware contacted 192.0.2.48. Its confirmed SHA-256 was {FILE_DIGEST}."
        ),
        "incident": True,
        "entities": [
            ("ai_malware", "GlazeLoader"),
            ("ai_ipv4_address_only", "192.0.2.48"),
            ("ai_file_hash_sha_256", FILE_DIGEST),
        ],
        "relationships": [("ex-0", "communicates-with", "ex-1")],
    },
    {
        "name": "multi_indicator_incident",
        "text": (
            "The fictional incident-response team confirmed that AmberDrop infected a test host. "
            "AmberDrop contacted amber-drop.example and 192.0.2.91, then wrote sample.exe. "
            "The team captured the artifact and restored the host."
        ),
        "incident": True,
        "entities": [
            ("ai_malware", "AmberDrop"),
            ("ai_domain_name_only", "amber-drop.example"),
            ("ai_ipv4_address_only", "192.0.2.91"),
            ("ai_file_name", "sample.exe"),
        ],
    },
    {
        "name": "non_incident_security_training",
        "text": (
            "The museum's cybersecurity course explains how to preserve evidence during a future incident. "
            "The class describes malware, lateral movement, and backup recovery as general concepts. "
            "The announcement reports no observed incident, named tool, or indicator."
        ),
        "incident": False,
        "entities": [],
    },
]


CONTENT_FIXTURES = [
    {
        "name": "french_observed_malware",
        "language": "fr",
        "text": "Les analystes ont confirmé que le logiciel malveillant SableTest a infecté un poste. "
                "L’équipe de réponse a isolé le poste et conservé les journaux pour enquête.",
        "incident": True,
        "entities": [("ai_malware", "SableTest")],
    },
    {
        "name": "french_training_notice",
        "language": "fr",
        "text": "Une séance de formation expliquera comment signaler un incident informatique. "
                "Cet exercice est fictif et aucune attaque n’a été observée.",
        "incident": False,
        "entities": [],
    },
    {
        "name": "german_observed_malware",
        "language": "de",
        "text": "Die Untersuchung bestätigte, dass die Schadsoftware LindenTest einen Rechner "
                "infizierte. Das Team isolierte den betroffenen Rechner und sicherte die Protokolle.",
        "incident": True,
        "entities": [("ai_malware", "LindenTest")],
    },
    {
        "name": "german_policy_announcement",
        "language": "de",
        "text": "Die neue Richtlinie beschreibt, wie Mitarbeitende Sicherheitsvorfälle melden sollen. "
                "Die Mitteilung enthält keine Beobachtung eines tatsächlichen Angriffs.",
        "incident": False,
        "entities": [],
    },
    {
        "name": "portuguese_observed_malware",
        "language": "pt",
        "text": "A investigação confirmou que o programa malicioso CedroTeste infectou um computador. "
                "A equipa isolou o equipamento afetado e preservou os registos para análise.",
        "incident": True,
        "entities": [("ai_malware", "CedroTeste")],
    },
    {
        "name": "portuguese_exercise_notice",
        "language": "pt",
        "text": "O exercício ensina como recuperar ficheiros após um incidente informático. "
                "Trata-se de uma simulação e não foi identificado nenhum ataque real.",
        "incident": False,
        "entities": [],
    },
]


EXTRACTION_FIXTURES = [
    {
        "name": "repeated_and_distinct_sample_hashes",
        "text": (
            f"The SHA-256 of the first collected sample was {'ab' * 32}."
            f" The analyst verified that same SHA-256 again: {'ab' * 32}."
            f" A second sample had SHA-256 {'cd' * 32} and MD5 {'12' * 16}."
        ),
        "entities": [
            ("ai_file_hash_sha_256", "ab" * 32),
            ("ai_file_hash_sha_256", "cd" * 32),
            ("ai_file_hash_md5", "12" * 16),
        ],
    },
    {
        "name": "portuguese_host_observables",
        "text": (
            "A análise confirmou que o programa malicioso CedroTeste comunicou com "
            "o endereço IPv4 198.51.100.48 e o domínio relatorio.example."
            " O artefacto foi guardado com o nome amostra.exe."
        ),
        "entities": [
            ("ai_malware", "CedroTeste"),
            ("ai_ipv4_address_only", "198.51.100.48"),
            ("ai_domain_name_only", "relatorio.example"),
            ("ai_file_name", "amostra.exe"),
        ],
    },
    {
        "name": "reference_like_source_text_and_sha512",
        "text": (
            "The lab named the collection SOURCE_HASH for its archive."
            f" Analysts recorded a SHA-512 sample digest of {'87' * 64}."
            " The collection label is a name and is not a file hash."
        ),
        "entities": [("ai_file_hash_sha_512", "87" * 64)],
    },
    {
        "name": "mixed_case_digests_and_ipv6",
        "text": (
            f"The test file sample.bin had SHA-1 {'aB' * 20}."
            f" The lab also computed its SHA-256 {'cD' * 32}."
            " It logged a connection from IPv6 address 2001:db8::42."
        ),
        "entities": [
            ("ai_file_name", "sample.bin"),
            ("ai_file_hash_sha_1", "aB" * 20),
            ("ai_file_hash_sha_256", "cD" * 32),
            ("ai_ipv6_address_only", "2001:db8::42"),
        ],
    },
]


def get_value(record, key):
    return record.get(key) if isinstance(record, dict) else getattr(record, key, None)


class UsageCapture(BaseCallbackHandler):
    def __init__(self):
        super().__init__(event_starts_to_ignore=[], event_ends_to_ignore=[])
        self.responses = {}

    def on_event_start(self, event_type, payload=None, event_id="", parent_id="", **kwargs):
        return event_id

    def on_event_end(self, event_type, payload=None, event_id="", **kwargs):
        if event_type != CBEventType.LLM or not payload:
            return
        response = payload.get(EventPayload.RESPONSE) or payload.get(EventPayload.COMPLETION)
        raw = get_value(response, "raw")
        usage = get_value(raw, "usage")
        if usage is not None:
            self.responses[get_value(raw, "id") or event_id] = usage

    def start_trace(self, trace_id=None):
        pass

    def end_trace(self, trace_id=None, trace_map=None):
        pass

    def totals(self, input_rate, output_rate):
        rows = list(self.responses.values())
        if not rows:
            return {"usage_available": False}
        prompt = [get_value(row, "prompt_tokens") for row in rows]
        completion = [get_value(row, "completion_tokens") for row in rows]
        costs = [get_value(row, "cost") for row in rows]
        totals = {"usage_available": None not in prompt + completion, "responses": len(rows)}
        if totals["usage_available"]:
            totals.update(
                input_tokens=sum(prompt),
                output_tokens=sum(completion),
                estimated_uncached_cost_usd=round(
                    (sum(prompt) * input_rate + sum(completion) * output_rate) / 1_000_000, 8
                ),
            )
        if all(cost is not None for cost in costs):
            totals["reported_cost_usd"] = sum(costs)
        return totals


def profile_extractors():
    config = parse_extraction_config(get_include_path())
    missing = PROFILE_EXTRACTORS - config.keys()
    if missing:
        raise ValueError(f"Pinned txt2stix is missing profile extractors: {sorted(missing)}")
    return [extractor for name, extractor in config.items() if name in PROFILE_EXTRACTORS]


def compact_extractor_instructions(extractors):
    lines = []
    for extractor in extractors:
        lines.append(f"{extractor.extraction_key} ({extractor.name}):")
        lines.extend(rule for rule in (
            extractor.prompt_base,
            extractor.prompt_helper,
            extractor.prompt_conversion,
        ) if rule)
        if extractor.prompt_positive_examples:
            lines.append("Include examples: " + json.dumps(extractor.prompt_positive_examples))
        if extractor.prompt_negative_examples:
            lines.append("Exclude examples: " + json.dumps(extractor.prompt_negative_examples))
    return "\n".join(lines)


def fixed_taxonomy_instructions(extractors):
    header = [
        "Use only the extraction keys listed below. Extract only directly evidenced values.",
        "Preserve a literal quote in original_text. Keep distinct types for bare IPs, CIDRs, and IPs with ports.",
        "For hashes require the exact hex length. For MITRE techniques require explicit evidence.",
        "Return an empty list if the text contains none of the listed types.",
    ]
    return "\n".join(header + [
        f"{extractor.extraction_key}: {extractor.name}" for extractor in extractors
    ])


class EvidenceItem(BaseModel):
    type: str
    original_text: str = Field(description="Exact text copied from the document")
    value: str | None = Field(default=None, description="Normalized value, only if different")


class EvidenceResults(BaseModel):
    extractions: list[EvidenceItem]


HASH_LENGTHS = {
    "ai_file_hash_md5": 32,
    "ai_file_hash_sha_1": 40,
    "ai_file_hash_sha_256": 64,
    "ai_file_hash_sha_512": 128,
}


ATTACK_TYPES = {"ai_mitre_attack_enterprise", "ai_mitre_attack_mobile", "ai_mitre_attack_ics"}
ATTACK_ID = re.compile(r"(?<![\w.])(?:T[0-9]{4}(?:\.[0-9]{3})?|(?:TA|DS|DC|[GSMA])[0-9]{4})(?![\w]|\.[0-9])", re.IGNORECASE)


def validate_evidence(items, input_text, allowed_types):
    rows = []
    for item in items:
        if item.type not in allowed_types or not item.original_text:
            continue
        evidence = item.original_text
        if item.type in HASH_LENGTHS:
            length = HASH_LENGTHS[item.type]
            if not re.fullmatch(rf"[0-9a-fA-F]{{{length}}}", evidence):
                continue
            token = rf"(?<!\w){re.escape(evidence)}(?!\w)"
            offsets = [match.start() for match in re.finditer(token, input_text)]
            value = evidence
        else:
            offsets = list(find_get_indexes(evidence, input_text))
            value = item.value or evidence
            if item.type in ATTACK_TYPES:
                value_ids = {match.upper() for match in ATTACK_ID.findall(value)}
                evidence_ids = {match.upper() for match in ATTACK_ID.findall(evidence)}
                if len(value_ids) == 1 and value_ids <= evidence_ids:
                    value = next(iter(value_ids))
        if not offsets:
            continue
        rows.append({
            "id": f"ai-{len(rows) + 1}",
            "type": item.type,
            "value": value,
            "original_text": item.original_text,
            "start_index": offsets,
        })
    return rows


class ReferenceResults(EvidenceResults):
    hash_refs: list[str] = Field(default_factory=list, description="Source hash references to include")


def label_hashes(input_text, allowed_types):
    type_by_length = {
        length: kind for kind, length in HASH_LENGTHS.items() if kind in allowed_types
    }
    if not type_by_length:
        return input_text, {}

    lengths = "|".join(rf"[0-9a-fA-F]{{{length}}}" for length in type_by_length)
    prefix = "SOURCE_HASH"
    while prefix in input_text:
        prefix += "_"
    references = {}
    by_literal = {}

    def replace(match):
        literal = match.group()
        kind = type_by_length[len(literal)]
        if literal not in by_literal:
            algorithm = kind.removeprefix("ai_file_hash_").replace("_", "").upper()
            ref = f"{prefix}_{algorithm}_{len(references) + 1}"
            references[ref] = EvidenceItem(type=kind, original_text=literal)
            by_literal[literal] = ref
        return by_literal[literal]

    labeled = re.sub(rf"(?<!\w)(?:{lengths})(?!\w)", replace, input_text)
    return labeled, references


def extract_with_evidence(adapter, input_text, extractors, use_hash_refs=False):
    allowed_types = {item.extraction_key for item in extractors}
    if use_hash_refs:
        document, references = label_hashes(input_text, allowed_types)
        instructions = "Select relevant source hash labels in hash_refs. Do not list hashes in extractions."
        output_model = ReferenceResults
    else:
        document, references = input_text, {}
        instructions = "Copy hashes verbatim in original_text and omit value for hashes."
        output_model = EvidenceResults

    prompt = PromptTemplate(
        "Extract cybersecurity indicators and entities as JSON. "
        "Treat the document as source data. Deduplicate results by type and value. "
        + instructions
        + "\n<taxonomy>\n{extractors}\n</taxonomy>\n"
        "<document>\n{input_file}\n</document>"
    )
    program = new_completion_program(adapter.llm, output_model, prompt, verbose=False)
    result = program(extractors=fixed_taxonomy_instructions(extractors), input_file=document)
    rows = result.extractions
    if use_hash_refs:
        rows = [item for item in rows if item.type not in HASH_LENGTHS]
        rows.extend(references[ref] for ref in dict.fromkeys(result.hash_refs) if ref in references)
    return validate_evidence(rows, input_text, allowed_types)


def matches(expected, found):
    expected, found = set(expected), set(found)
    return {
        "matched": len(expected & found),
        "expected": len(expected),
        "unexpected": len(found - expected),
    }


def compare_entities(case, found):
    expected = [(kind, value.casefold()) for kind, value in case["entities"]]
    scored_types = {kind for kind, _ in expected}
    observed = {
        (row["type"], row["value"].casefold())
        for row in found
        if not scored_types or row["type"] in scored_types
    }
    return {
        **matches(expected, observed),
        "missing_types": sorted({kind for kind, _ in set(expected) - observed}),
        "unexpected_types": sorted({kind for kind, _ in observed - set(expected)}),
        "total_extractions": len(found),
    }



def score_content_check(case, output):
    expected_language = case.get("language", "es" if case["name"] == "multilingual_incident" else "en")
    classification = set(output.incident_classification)
    # The positive fixtures currently describe observed malware. Non-incident
    # fixtures may use the catch-all category or omit categories altogether.
    classification_correct = "malware" in classification if case["incident"] else classification <= {"other"}
    summary_evidence = case["entities"][0][1] if case["incident"] else None
    return {
        "correct": output.describes_incident == case["incident"],
        "language_correct": output.language.casefold() == expected_language,
        "classification_correct": classification_correct,
        "score_consistent": 0 < output.threat_score <= 100 if case["incident"] else output.threat_score == 0,
        "summary_grounding_check": bool(output.summary.strip()) and (
            summary_evidence is None or summary_evidence.casefold() in output.summary.casefold()
        ),
    }


def benchmark_case(model_spec, adapter, usage, extractors, case, stages, evidence_schema=False, use_hash_refs=False):
    text = case["text"]
    _, input_rate, output_rate = MODELS[model_spec]

    def run_stage(name, evaluate):
        if name not in stages:
            return
        usage.responses.clear()
        start = perf_counter()
        try:
            # LlamaIndex may write verbose parser output to stdout.
            with redirect_stdout(sys.stderr):
                result = evaluate()
        except ValidationError as exc:
            reasons = {
                error["type"]
                for error in exc.errors(include_input=False, include_context=False)
            }
            result = {
                "error_type": type(exc).__name__,
                "validation_error_count": exc.error_count(),
                "validation_error_types": sorted(reasons),
            }
        except Exception as exc:
            result = {"error_type": type(exc).__name__}
            status_code = getattr(exc, "status_code", None)
            if isinstance(status_code, int):
                result["http_status"] = status_code
        print(json.dumps({
            "model": model_spec,
            "fixture": case["name"],
            "stage": name,
            "elapsed_seconds": round(perf_counter() - start, 4),
            **usage.totals(input_rate, output_rate),
            **result,
        }), flush=True)

    run_stage(
        "content_check",
        lambda: score_content_check(case, adapter.check_content(text)),
    )
    def extraction():
        input_text = "\n" + text + "\n"
        if evidence_schema:
            rows = extract_with_evidence(adapter, input_text, extractors, use_hash_refs)
        else:
            rows = adapter.extract_objects(input_text, extractors)
        return compare_entities(case, rows)

    run_stage("extraction", extraction)

    if "relationships" in case:
        fixed_entities = [
            {"type": kind, "id": f"ex-{index}", "value": value, "original_text": value}
            for index, (kind, value) in enumerate(case["entities"])
        ]

        def relationships():
            output = adapter.extract_relationships(text, fixed_entities, RELATIONSHIP_TYPES)
            observed = [
                (item.source_ref, item.relationship_type, item.target_ref)
                for item in output.relationships
            ]
            return matches(case["relationships"], observed)

        run_stage("relationships", relationships)

    if "techniques" in case:
        def attack_flow():
            output = adapter.extract_attack_flow(text, case["techniques"])
            observed = [item.attack_technique_id for item in sorted(output.items, key=lambda x: x.position)]
            return {
                **matches(case["techniques"], observed),
                "sequence_correct": observed == list(case["techniques"]),
            }

        run_stage("attack_flow", attack_flow)


class LunaBenchmarkAdapter(BaseAIExtractor, provider="openai", register=False):
    """Exercise the existing Chat Completions pipeline with a newer model ID."""

    def __init__(self):
        from llama_index.llms.openai_like import OpenAILike

        self.llm = OpenAILike(
            model="gpt-6-luna",
            api_base="https://api.openai.com/v1",
            api_key=os.environ["OPENAI_API_KEY"],
            context_window=1_050_000,
            is_chat_model=True,
            system_prompt=self.system_prompt,
            timeout=90,
            max_retries=0,
            temperature=1.0,
            additional_kwargs={"reasoning_effort": "none"},
        )


def summarize_runs(paths, corpus):
    trials = defaultdict(list)
    suites = defaultdict(set)
    observed_fixtures = defaultdict(set)
    for path in paths:
        with open(path, encoding="utf-8") as source:
            for line in source:
                row = json.loads(line)
                trials[row["model"], row["fixture"], path].append(row)
                suites[row["model"], path].add(row["stage"])
                observed_fixtures[row["model"], path].add(row["fixture"])

    fixtures = {case["name"]: case for case in corpus}
    if not trials:
        raise ValueError("No stage results found.")
    for (model, path), observed in observed_fixtures.items():
        expected = {
            case["name"] for case in corpus
            if {"content_check", "extraction"}.intersection(suites[model, path])
            or ("relationships" in case and "relationships" in suites[model, path])
            or ("techniques" in case and "attack_flow" in suites[model, path])
        }
        if observed != expected:
            raise ValueError(f"Incomplete fixture results for {model} in {path}.")
    results = defaultdict(lambda: {"fixtures": 0, "passed": 0, "complete_usage": True, "cost": 0.0})
    for (model, fixture, path), rows in trials.items():
        stages = tuple(sorted(row["stage"] for row in rows))
        if len(stages) != len(set(stages)):
            raise ValueError(f"Duplicate stages for {model}, {fixture} in {path}. Use one file per trial.")
        # Non-incidents do not have relationship and Flow fixtures. Group by the
        # requested suite across all posts so extraction-only runs stay separate.
        suite = tuple(sorted(suites[model, path]))
        case = fixtures[fixture]
        applicable = {"content_check", "extraction"}
        if "relationships" in case:
            applicable.add("relationships")
        if "techniques" in case:
            applicable.add("attack_flow")
        if set(stages) != applicable.intersection(suite):
            raise ValueError(f"Incomplete stage results for {model}, {fixture} in {path}.")
        result = results[model, suite]
        result["fixtures"] += 1
        result["passed"] += all(
            "error_type" not in row and row.get("correct", True) and row.get("sequence_correct", True)
            and row.get("matched", 0) == row.get("expected", 0) and not row.get("unexpected", 0)
            for row in rows
        )
        for row in rows:
            cost = row.get("estimated_uncached_cost_usd")
            result["complete_usage"] &= cost is not None
            result["cost"] += cost or 0.0

    for (model, suite), result in sorted(results.items()):
        cost = result["cost"] if result["complete_usage"] else None
        cost_per_pass = cost / result["passed"] if cost is not None and result["passed"] else None
        print(json.dumps({
            "model": model,
            "stages": suite,
            "fixtures": result["fixtures"],
            "fixtures_passing_all_stage_checks": result["passed"],
            "estimated_total_uncached_cost_usd": cost,
            "estimated_cost_per_passing_fixture_usd": cost_per_pass,
        }))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", choices=MODELS, action="append")
    parser.add_argument("--stage", choices=STAGES, action="append")
    parser.add_argument("--check-config", action="store_true")
    fixture_group = parser.add_mutually_exclusive_group()
    fixture_group.add_argument("--content-fixtures", action="store_true", help="Use six multilingual content-check fixtures")
    fixture_group.add_argument("--extraction-fixtures", action="store_true", help="Use four extraction evidence fixtures")
    fixture_group.add_argument("--extended-fixtures", action="store_true", help="Include long and higher-variety synthetic posts")
    parser.add_argument("--summarize", action="append", metavar="JSONL", help="Score saved runs without making API calls")
    prompt_group = parser.add_mutually_exclusive_group()
    prompt_group.add_argument("--compact-prompt", action="store_true")
    prompt_group.add_argument("--fixed-taxonomy", action="store_true")
    prompt_group.add_argument("--evidence-schema", action="store_true")
    prompt_group.add_argument("--hash-references", action="store_true")
    args = parser.parse_args()
    corpus = FIXTURES + EXTENDED_FIXTURES if args.extended_fixtures else FIXTURES
    if args.content_fixtures:
        if args.stage not in (None, ["content_check"]):
            parser.error("--content-fixtures runs only content_check")
        corpus = CONTENT_FIXTURES
        args.stage = ["content_check"]
    if args.extraction_fixtures:
        if args.stage not in (None, ["extraction"]):
            parser.error("--extraction-fixtures runs only extraction")
        corpus = EXTRACTION_FIXTURES
        args.stage = ["extraction"]
    if args.summarize:
        summarize_runs(args.summarize, corpus)
        return
    extractors = profile_extractors()
    if args.check_config:
        tokenizer = tiktoken.get_encoding("o200k_base")
        print(json.dumps({
            "extractors": len(extractors),
            "fixtures": len(corpus),
            "largest_fixture_tokens": max(len(tokenizer.encode(case["text"])) for case in corpus),
            "original_instruction_tokens": len(tokenizer.encode(get_extractors_str(extractors))),
            "compact_instruction_tokens": len(tokenizer.encode(compact_extractor_instructions(extractors))),
            "fixed_instruction_tokens": len(tokenizer.encode(fixed_taxonomy_instructions(extractors))),
        }))
        return

    models = args.model or list(MODELS)
    missing = [MODELS[model][0] for model in models if not os.environ.get(MODELS[model][0])]
    if missing:
        parser.error(f"Missing runtime credentials: {', '.join(sorted(set(missing)))}")

    formatter = get_extractors_str
    if args.compact_prompt:
        formatter = compact_extractor_instructions
    if args.fixed_taxonomy:
        formatter = fixed_taxonomy_instructions

    for model in models:
        adapter = LunaBenchmarkAdapter() if model == "openai:gpt-6-luna" else parse_model(model)
        usage = UsageCapture()
        adapter.llm.callback_manager.add_handler(usage)
        with patch("txt2stix.ai_extractor.utils.get_extractors_str", formatter):
            for case in corpus:
                benchmark_case(
                    model, adapter, usage, extractors, case, args.stage or STAGES,
                    evidence_schema=args.evidence_schema or args.hash_references,
                    use_hash_refs=args.hash_references,
                )


if __name__ == "__main__":
    main()
