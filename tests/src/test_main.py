import tempfile
from types import SimpleNamespace
import pytest
from unittest import mock
from unittest.mock import MagicMock, patch
from pathlib import Path
import sys
import os
from weakref import ref

from txt2stix.utils import RELATIONSHIP_TYPES, remove_links

from txt2stix.ai_extractor.openai import OpenAIExtractor
from txt2stix.txt2stix import (
    main,
    newLogger,
    parse_args,
    parse_bool,
    parse_extractors_globbed,
    parse_model,
    parse_ref,
    setLogFile,
    split_comma,
    range_type,
    parse_labels,
    load_env,
    # run_txt2stix,
    # process_extracts,
    process_extracts,
    extraction_phase,
    processing_phase,
    run_extractors,
    extract_relationships,
    validate_token_count,
)
from txt2stix.common import FatalException, MinorException
from txt2stix.bundler import txt2stixBundler
import argparse


@pytest.fixture
def mock_environment():
    envs = {}
    for env in ["INPUT_TOKEN_LIMIT", "CTIBUTLER_BASE_URL", "VULMATCH_BASE_URL"]:
        if os.getenv(env):
            envs[env] = os.environ[env]
    os.environ["INPUT_TOKEN_LIMIT"] = "1000"
    os.environ["CTIBUTLER_BASE_URL"] = "https://example.com"
    os.environ["VULMATCH_BASE_URL"] = "https://example.com"
    yield
    # Cleanup
    os.environ.pop("INPUT_TOKEN_LIMIT", None)
    os.environ.pop("CTIBUTLER_BASE_URL", None)
    os.environ.pop("VULMATCH_BASE_URL", None)

    # restore original env
    os.environ.update(envs)


def test_parse_ref():
    assert parse_ref("ref1=ref2d") == dict(source_name="ref1", external_id="ref2d")
    with pytest.raises(argparse.ArgumentTypeError):
        parse_ref("invalid ref")


def test_parse_model():
    assert isinstance(parse_model("openai"), OpenAIExtractor)
    with pytest.raises(argparse.ArgumentTypeError):
        parse_model("invalid:model")


def test_split_comma():
    assert split_comma("a,b,c") == ["a", "b", "c"]
    assert split_comma("a") == ["a"]
    assert split_comma("") == []


def test_range_type():
    range_fn = range_type(10, 20)
    assert range_fn("15") == 15
    with pytest.raises(argparse.ArgumentTypeError):
        range_fn("5")
    with pytest.raises(argparse.ArgumentTypeError):
        range_fn("25")


def test_parse_labels():
    assert parse_labels("label1,label2") == ["label1", "label2"]
    with pytest.raises(argparse.ArgumentTypeError):
        parse_labels("label1,label-2")


def test_parse_args():
    with mock.patch(
        "sys.argv",
        [
            "program",
            "--input-file",
            "test.txt",
            "--name",
            "test-report",
            "--relationship_mode",
            "standard",
        ],
    ):
        mock_file = mock.MagicMock()
        mock_file.exists.return_value = True
        with mock.patch("pathlib.Path.exists", return_value=True) as p:
            args = parse_args()
            assert args.input_file == Path("test.txt")
            assert args.name == "test-report"
            assert args.admiralty_source_reliability is None
            assert args.admiralty_information_credibility is None
            assert args.pap_level is None


def test_parse_admiralty_args():
    with mock.patch(
        "sys.argv",
        [
            "program",
            "--input-file",
            "test.txt",
            "--name",
            "test-report",
            "--relationship_mode",
            "standard",
            "--admiralty-source-reliability",
            "b",
            "--admiralty-information-credibility",
            "2",
        ],
    ):
        with mock.patch("pathlib.Path.exists", return_value=True):
            args = parse_args()

    assert args.admiralty_source_reliability == "B"
    assert args.admiralty_information_credibility == 2


@pytest.mark.parametrize(
    ("argument", "value"),
    [
        ("--admiralty-source-reliability", "G"),
        ("--admiralty-information-credibility", "7"),
    ],
)
def test_parse_invalid_admiralty_args(argument, value):
    with mock.patch(
        "sys.argv",
        [
            "program",
            "--input-file",
            "test.txt",
            "--name",
            "test-report",
            "--relationship_mode",
            "standard",
            argument,
            value,
        ],
    ):
        with mock.patch("pathlib.Path.exists", return_value=True):
            with pytest.raises(SystemExit):
                parse_args()


@pytest.mark.parametrize("pap_level", ["clear", "green", "amber", "red", "white"])
def test_parse_pap_args(pap_level):
    with mock.patch(
        "sys.argv",
        [
            "program",
            "--input-file",
            "test.txt",
            "--name",
            "test-report",
            "--relationship_mode",
            "standard",
            "--pap-level",
            pap_level,
        ],
    ):
        with mock.patch("pathlib.Path.exists", return_value=True):
            args = parse_args()

    assert args.pap_level == pap_level


def test_parse_invalid_pap_args():
    with mock.patch(
        "sys.argv",
        [
            "program",
            "--input-file",
            "test.txt",
            "--name",
            "test-report",
            "--relationship_mode",
            "standard",
            "--pap-level",
            "invalid",
        ],
    ):
        with mock.patch("pathlib.Path.exists", return_value=True):
            with pytest.raises(SystemExit):
                parse_args()


def test_parse_args_fails(monkeypatch):
    tmp = tempfile.NamedTemporaryFile(prefix="test_parse_args_fails")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "program",
            "--input-file",
            tmp.name,
            "--name",
            "a" * 125,
            "--relationship_mode",
            "standard",
        ],
    )
    with pytest.raises(argparse.ArgumentError, match="max 124 characters"):
        parse_args()

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "program",
            "--input-file",
            tmp.name,
            "--name",
            "a",
            "--relationship_mode",
            "ai",
        ],
    )
    with pytest.raises(
        argparse.ArgumentError,
        match="relationship_mode is set to AI, --ai_settings_relationships is required",
    ):
        parse_args()

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "program",
            "--input-file",
            tmp.name,
            "--name",
            "a",
            "--relationship_mode",
            "standard",
            "--ai_create_attack_flow",
        ],
    )
    with pytest.raises(
        argparse.ArgumentError,
        match="argument --ai_create_attack_flow: --ai_settings_relationships must be set",
    ):
        parse_args()

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "program",
            "--input-file",
            tmp.name,
            "--name",
            "a",
            "--relationship_mode",
            "standard",
            "--ai_create_attack_navigator_layer",
        ],
    )
    with pytest.raises(
        argparse.ArgumentError,
        match="argument --ai_create_attack_navigator_layer: --ai_settings_relationships must be set",
    ):
        parse_args()

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "program",
            "--input-file",
            tmp.name,
            "--name",
            "a",
            "--relationship_mode",
            "standard",
            "--use_extractions",
            "ai_ipv4_address_only",
        ],
    )
    with pytest.raises(
        argparse.ArgumentError,
        match="ai based extractors are passed, --ai_settings_extractions is required",
    ):
        parse_args()


def test_load_env(mock_environment):
    """Test if environment loading and validation works."""
    load_env()
    assert os.getenv("INPUT_TOKEN_LIMIT") == "1000"
    assert os.getenv("CTIBUTLER_BASE_URL") == "https://example.com"


def test_load_env_missing_variable(mock_environment):
    """Test if an exception is raised when required env variable is missing"""
    os.environ.pop("INPUT_TOKEN_LIMIT", None)
    with pytest.raises(FatalException):
        load_env()


def test_parse_extractors_globbed():
    abcd_pattern = SimpleNamespace(type="pattern")
    abcd_lookup = SimpleNamespace(type="lookup")
    efgh_lookup = SimpleNamespace(type="lookup")
    all_extractors = {
        "abcd_pattern": abcd_pattern,
        "abcd_lookup": abcd_lookup,
        "efgh_lookup": efgh_lookup,
        "null_extractor": None,
    }
    with (
        patch("txt2stix.pattern.load_extractor"),
        patch("txt2stix.lookups.load_lookup"),
    ):
        assert parse_extractors_globbed(
            "extractor", all_extractors, "abcd_pattern"
        ) == {"pattern": {"abcd_pattern": abcd_pattern}}

        assert parse_extractors_globbed("extractor", all_extractors, "abcd_*") == {
            "pattern": {"abcd_pattern": abcd_pattern},
            "lookup": {"abcd_lookup": abcd_lookup},
        }

    with pytest.raises(argparse.ArgumentTypeError, match="`bad_pattern` has 0 matches"):
        parse_extractors_globbed("extractor", all_extractors, "bad_pattern")

    with pytest.raises(
        argparse.ArgumentTypeError,
        match="extractor `null_extractor`: 'NoneType' object has no attribute 'type'",
    ):
        parse_extractors_globbed("extractor", all_extractors, "null*")


@pytest.mark.parametrize(
    ["string", "expected"],
    [
        ("yes", True),
        ("YeS", True),
        ("y", True),
        ("Y", True),
        ("1", True),
        ("0", False),
        ("n", False),
        ("no", False),
        ("NO", False),
    ],
)
def test_parse_bool(string, expected):
    assert parse_bool(string) == expected


def test_main_func():
    input_text = "fake input text"
    processed_text = "processed input text"
    with (
        mock.patch("txt2stix.txt2stix.parse_args") as mock_parse_args,
        mock.patch("txt2stix.txt2stix.setLogFile") as mock_set_log_file,
        mock.patch(
            "txt2stix.txt2stix.remove_links",
            wraps=remove_links,
            return_value=processed_text,
        ) as mock_remove_links,
        mock.patch("txt2stix.txt2stix.load_env") as mock_load_env_fn,
        mock.patch("txt2stix.txt2stix.txt2stixBundler") as mock_bundler_cls,
        mock.patch("txt2stix.txt2stix.run_txt2stix") as mock_run_txt2stix,
        mock.patch("txt2stix.txt2stix.Path.write_text") as mock_write_text,
    ):
        mock_parse_args.return_value.input_file.read_text.return_value = input_text
        main()

        mock_set_log_file.assert_called_once()
        mock_parse_args.assert_called_once()
        mock_run_txt2stix.assert_called_once_with(
            mock_bundler_cls.return_value,
            processed_text,
            mock_parse_args.return_value.use_extractions,
            input_token_limit=int(os.environ["INPUT_TOKEN_LIMIT"]),
            **mock_parse_args.return_value.__dict__,
        )
        mock_bundler_cls.return_value.to_json.assert_called()
        mock_write_text.assert_called()


def test_setLogFile():
    tmp = tempfile.NamedTemporaryFile(prefix="setlogfile")
    p = Path(tmp.name)
    logger = newLogger("txt2stix")
    setLogFile(logger, p)
    assert p.exists(), "log file should be created"


def named_ai_extractor_mock(name, retval):
    m = MagicMock()
    m.extractor_name = name
    m.extract_objects.return_value = retval
    return m


def test_run_extractors():
    with (
        patch("txt2stix.lookups.extract_all") as mock_lookup__extract_all,
        patch("txt2stix.pattern.extract_all") as mock_pattern__extract_all,
    ):
        mock_lookup__extract_all.return_value = [
            dict(value="lookup1"),
            dict(value="lookup2"),
        ]
        mock_pattern__extract_all.return_value = [
            dict(value="pattern1"),
            dict(value="pattern2"),
        ]

        # test pattern and lookup (no bundler processing in run_extractors)
        all_extracts = run_extractors(dict(lookup=dict(a=1), pattern=dict(b=2)), "")

        # ensure returned structure contains the lists and each item got an id
        assert "lookup" in all_extracts and "pattern" in all_extracts
        for lst in all_extracts.values():
            for item in lst:
                assert isinstance(item, dict)
                assert "id" in item and item["id"].startswith("ex-")

        # test pattern and ai with one failing extractor
        ai_extractors = [
            named_ai_extractor_mock("llm:model2", [dict(value="value 0")]),
            named_ai_extractor_mock(
                "openai:model1", [dict(value="ai3"), dict(value="ai9")]
            ),
            MagicMock(),
        ]
        ai_extractors[-1].extract_objects.side_effect = Exception

        all_extracts = run_extractors(
            dict(lookup=dict(a=1), pattern=dict(b=2), ai=dict(c=1)),
            "",
            ai_extractors=ai_extractors,
        )

        # succeeded AI extractors should appear
        assert any(k.startswith("ai-") for k in all_extracts.keys())
        assert set(all_extracts) == {
            "lookup",
            "pattern",
            "ai-llm:model2",
            "ai-openai:model1",
        }
        # failing extractor should not break others; items should still have ids
        for lst in all_extracts.values():
            for item in lst:
                assert "id" in item


def test_extract_relationships():
    text = "TEXT_CONTENT"
    all_extracts = {"lookup": [1, 2], "ai": [3, 4]}
    mock_ai_session = MagicMock()
    mock_ai_session.extract_relationships.return_value.model_dump.return_value = {
        "relationships": [1, 2]
    }

    relationships = extract_relationships(text, all_extracts, mock_ai_session)

    mock_ai_session.extract_relationships.assert_called_once_with(
        text, [1, 2, 3, 4], RELATIONSHIP_TYPES
    )
    mock_ai_session.extract_relationships.return_value.model_dump.assert_called()
    assert (
        relationships
        == mock_ai_session.extract_relationships.return_value.model_dump.return_value
    )

    # exception path returns None
    mock_ai_session.extract_relationships.side_effect = Exception
    assert extract_relationships(text, all_extracts, mock_ai_session) is None


def test_check_credentials(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["program", "--check_credentials"])
    with pytest.raises(SystemExit):
        parse_args()


def test_process_extracts_normal_and_none():
    """Ensure process_extracts calls bundler.process_observables for each key,
    and handles None/empty input without error."""
    bundler = MagicMock()
    all_extracts = {"lookup": ["l1", "l2"], "pattern": ["p1"], "ai-ex1": ["a1", "a2"]}

    # Normal case
    process_extracts(bundler, all_extracts)
    assert bundler.process_observables.call_count == len(all_extracts)
    bundler.process_observables.assert_any_call(["l1", "l2"])
    bundler.process_observables.assert_any_call(["p1"])
    bundler.process_observables.assert_any_call(["a1", "a2"])

    # None or empty should not raise and should not call further
    bundler.reset_mock()
    process_extracts(bundler, {})
    process_extracts(bundler, None)
    bundler.process_observables.assert_not_called()


def test_process_extracts_handles_exceptions():
    """If bundler.process_observables raises for one key, process_extracts should continue."""

    def side_effect(extracts):
        if extracts == ["bad"]:
            raise Exception("boom")

    bundler = MagicMock()
    bundler.process_observables.side_effect = side_effect

    all_extracts = {"good": ["ok"], "badkey": ["bad"], "also_good": ["ok2"]}

    # Should not raise
    process_extracts(bundler, all_extracts)

    # All three attempted
    assert bundler.process_observables.call_count == 3


def test_extraction_phase_runs_extractors_and_relationships():
    preprocessed_text = "SOME TEXT"
    extractors_map = {"lookup": {"l": 1}, "pattern": {"p": 1}, "ai": {"a": 1}}

    with (
        patch("txt2stix.txt2stix.run_extractors") as mock_run_extractors,
        patch("txt2stix.txt2stix.extract_relationships") as mock_extract_relationships,
        patch("txt2stix.txt2stix.validate_token_count") as mock_validate_token_limit,
    ):
        mock_run_extractors.return_value = {"lookup": ["l1"], "pattern": ["p1"]}
        mock_extract_relationships.return_value = {"relationships": ["r1"]}

        data = extraction_phase(
            preprocessed_text,
            extractors_map,
            ai_content_check_provider=None,
            input_token_limit=10,
            ai_settings_extractions=["ai_1", "ai_2"],
            ai_settings_relationships=None,
            relationship_mode="ai",
        )

        mock_run_extractors.assert_called_once()
        mock_extract_relationships.assert_called_once()
        assert data.extractions == {"lookup": ["l1"], "pattern": ["p1"]}
        assert data.relationships == {"relationships": ["r1"]}


def test_processing_phase_applies_extracts_and_relationships():
    preprocessed_text = "SOME TEXT"
    # prepare data object similar to Txt2StixData
    data = SimpleNamespace()
    mock1 = {"name": "observable1", "error": "some error"}
    mock2 = {"name": "observable2", "error": "some error"}
    data.extractions = {"lookup": [mock1], "pattern": [mock2]}
    data.relationships = {"relationships": ["r1"]}
    data.content_check = None
    data.language = None

    bundler = MagicMock()
    bundler.report = SimpleNamespace(external_references=[], labels=[])

    processing_phase(
        bundler,
        preprocessed_text,
        data,
        ai_create_attack_flow=False,
        ai_create_attack_navigator_layer=False,
    )

    bundler.process_observables.assert_any_call([mock1])
    bundler.process_observables.assert_any_call([mock2])
    assert "error" not in mock2  # ensure no error field removal in this test
    assert "error" not in mock1  # ensure no error field removal in this test
    bundler.process_relationships.assert_called_once_with(["r1"])


def test_run_extractors():
    """Test run_extractors returns dict with id fields and handles AI extractor failures."""
    text_content = "SAMPLE TEXT"
    extractors_map = {
        "lookup": {"lookup1": MagicMock()},
        "pattern": {"pattern1": MagicMock()},
        "ai": {"ai1": MagicMock()},
    }

    mock_ai_extractor1 = MagicMock()
    mock_ai_extractor1.extractor_name = "ai_extractor_1"
    mock_ai_extractor1.extract_objects.return_value = [
        {"type": "ipv4", "value": "1.1.1.1"}
    ]

    mock_ai_extractor2 = MagicMock()
    mock_ai_extractor2.extractor_name = "ai_extractor_2"
    mock_ai_extractor2.extract_objects.side_effect = Exception("AI extraction failed")

    with (
        patch("txt2stix.txt2stix.lookups.extract_all") as mock_lookup,
        patch("txt2stix.txt2stix.pattern.extract_all") as mock_pattern,
    ):

        mock_lookup.return_value = [{"type": "domain", "value": "example.com"}]
        mock_pattern.return_value = [{"type": "url", "value": "http://test.com"}]

        result = run_extractors(
            extractors_map,
            text_content,
            ai_extractors=[mock_ai_extractor1, mock_ai_extractor2],
        )

        # Verify lookup and pattern were called
        assert "lookup" in result
        assert "pattern" in result
        assert "ai-ai_extractor_1" in result

        # Verify all extracts have 'id' field
        all_extracts = []
        for extracts in result.values():
            all_extracts.extend(extracts)

        for i, extract in enumerate(all_extracts):
            assert "id" in extract
            assert extract["id"].startswith("ex-")

        # Verify AI extractor 2 failure was handled (should not be in results)
        assert "ai-ai_extractor_2" not in result


def test_extract_relationships():
    """Test extract_relationships calls AI session and handles exceptions."""
    text = "TEXT_CONTENT"
    all_extracts = {
        "lookup": [{"id": "ex-0"}, {"id": "ex-1"}],
        "ai": [{"id": "ex-2"}, {"id": "ex-3"}],
    }
    mock_ai_session = MagicMock()
    mock_ai_session.extract_relationships.return_value.model_dump.return_value = {
        "relationships": [{"source": "ex-0", "target": "ex-2"}]
    }

    relationships = extract_relationships(text, all_extracts, mock_ai_session)

    # Verify extract_relationships was called with flattened list
    called_args = mock_ai_session.extract_relationships.call_args
    assert len(called_args[0][1]) == 4  # flattened list of 4 extracts
    assert called_args[0][2] == RELATIONSHIP_TYPES

    mock_ai_session.extract_relationships.return_value.model_dump.assert_called()
    assert relationships == {"relationships": [{"source": "ex-0", "target": "ex-2"}]}

    # Test exception handling - should return None
    mock_ai_session.extract_relationships.side_effect = Exception("AI failed")
    assert extract_relationships(text, all_extracts, mock_ai_session) is None


def test_relationship_provider_filters_self_references_before_serialization():
    from txt2stix.ai_extractor.base import BaseAIExtractor
    from txt2stix.ai_extractor.data_models import RelationshipList

    result = RelationshipList.model_validate({
        "success": True,
        "relationships": [
            {"source_ref": "ex-1", "target_ref": "ex-1", "relationship_type": "uses"},
            {"source_ref": "ex-1", "target_ref": "ex-2", "relationship_type": "uses"},
        ],
    })
    with patch.object(BaseAIExtractor, "_get_relationship_program", return_value=lambda **_: result):
        filtered = BaseAIExtractor().extract_relationships("body", [], ["uses"])
    assert filtered.model_dump() == {
        "success": True,
        "relationships": [{"source_ref": "ex-1", "target_ref": "ex-2", "relationship_type": "uses"}],
    }


def test_validate_token_count():
    """Test validate_token_count raises FatalException when limit exceeded."""

    # Test case 1: Should not raise when under limit
    mock_extractor1 = MagicMock()
    mock_extractor1.extractor_name = "test_extractor_under_limit"
    mock_extractor1.count_tokens.return_value = 500

    validate_token_count(1000, "test input 1", [mock_extractor1])

    # Test case 2: Should raise when over limit
    mock_extractor2 = MagicMock()
    mock_extractor2.extractor_name = "test_extractor_over_limit"
    mock_extractor2.count_tokens.return_value = 1500

    with pytest.raises(FatalException, match="exceeds INPUT_TOKEN_LIMIT"):
        validate_token_count(1000, "test input 2", [mock_extractor2])


def test_token_counts_reuse_only_the_current_document():
    class Document(str):
        pass

    class Extractor:
        extractor_name = "fixture"
        calls = 0

        def count_tokens(self, content):
            self.calls += 1
            return len(content)

    model = Extractor()
    document = Document("article")
    model_reference, document_reference = ref(model), ref(document)
    counts = {}
    validate_token_count(100, document, [model], counts=counts)
    validate_token_count(100, document, [model], counts=counts)
    assert model.calls == 1
    validate_token_count(100, Document("another article"), [model])
    assert model.calls == 2
    del model, document, counts
    assert model_reference() is None
    assert document_reference() is None
