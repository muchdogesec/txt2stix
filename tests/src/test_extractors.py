import pytest
from txt2stix import get_all_extractors, pattern, lookups

all_extractors = get_all_extractors()


@pytest.mark.parametrize(
    "extractor_name",
    [
        k
        for k, v in all_extractors.items()
        if k not in ["pattern_ipv6_address_only", "pattern_user_agent"]
    ],
)
def test_extractor(extractor_name):
    extractor = all_extractors[extractor_name]
    text_content = "===== [POSITIVE] ======\n{positives}\n===== [NEGATIVE] ======\n{negatives}".format(
        positives="  ".join(extractor.prompt_positive_examples),
        negatives="\n".join(extractor.prompt_negative_examples),
    )
    match extractor.type:
        case "pattern":
            extractor.load()
            out = pattern.extract_all([extractor], text_content)
            # assert False, f"{out} + {text_content}"
            outputs = {item["value"] for item in out}
            if outputs:
                assert outputs.isdisjoint(
                    extractor.prompt_negative_examples
                ), "some negative items extracted"
            assert outputs == set(
                extractor.prompt_positive_examples
            ), "some positive items not extracted"
        case "lookup":
            extractor.load()
            out = lookups.extract_all([extractor], text_content)
            # assert False, f"{out} + {text_content}"
            outputs = {item["value"] for item in out}
            if outputs:
                assert outputs.isdisjoint(
                    extractor.prompt_negative_examples
                ), "some negative items extracted"
            assert outputs == set(
                extractor.prompt_positive_examples
            ), "some positive items not extracted"
        case _:
            pass


@pytest.mark.parametrize(("bits", "digits"), [(256, 64), (512, 128)])
def test_sha2_hash_boundaries(bits, digits):
    extractor = all_extractors[f"pattern_file_hash_sha_{bits}"]
    digest = "9f" * (digits // 2)
    text = f"{digest} next {digest}! {digest}0 prefix_{digest} {digest}"
    [match] = pattern.extract_all([extractor], text)

    assert match["value"] == digest
    assert match["start_index"] == [0, len(digest) + len(" next "), len(text) - len(digest)]


def test_pattern_cve_variable_length_and_source_offsets():
    extractor = all_extractors["pattern_cve_id"]
    first = "CVE-2026-0123"
    long_id = "CVE-2026-1234567"
    mixed_case = "cVe-2026-1234567"
    five_digits = "CVE-2026-12345"
    text = (
        f"{first} ({long_id}), {mixed_case}. {five_digits}; "
        f"CVE-2026-123 CVE-2026-012345 CVE-٢٠٢٦-١٢٣٤ x{first}."
    )

    extracted = {item["value"]: item["start_index"] for item in pattern.extract_all([extractor], text)}

    assert extracted == {
        first: [0],
        long_id: [text.index(long_id), text.index(mixed_case)],
        five_digits: [text.index(f"{five_digits};")],
    }


def test_wrapped_cve_ids_preserve_original_spans():
    from txt2stix.pattern.extractors.others.cve_extractor import CVEExtractor

    text = "CVE-\n2026-\n  12345 description\nCVE-2026-\r\n12346\nCVE-2026-\n\n12347"
    rows = CVEExtractor.extract_extraction_from_text(text)

    assert [row["value"] for row in rows] == ["CVE-2026-12345", "CVE-2026-12346"]
    for row in rows:
        offset = row["start_index"]
        evidence = row["original_text"]
        assert text[offset:offset + len(evidence)] == evidence


def test_wrapped_cve_merges_occurrences_without_changing_offsets():
    literal = "CVE-2026-12345"
    wrapped = "CVE-2026-\r\n12345"
    text = f"{literal}\n{wrapped}"

    [row] = pattern.extract_all([all_extractors["pattern_cve_id"]], text)

    assert row["value"] == literal
    assert row["start_index"] == [0, len(literal) + 1]
    assert "original_text" not in row


def test_wrapped_cve_respects_variable_length_and_ascii_rules():
    from txt2stix.pattern.extractors.others.cve_extractor import CVEExtractor

    literal = "CVE-2026-765432"
    text = "Entry cVe-2026-  \r\n  765432\nCVE-\n2026-0001\nCVE-2026-\n00001\nCVE-2026-\n１２３４"
    rows = CVEExtractor.extract_extraction_from_text(text)
    assert [row["value"] for row in rows] == [literal, "CVE-2026-0001"]
    assert [row["start_index"] for row in rows] == [len("Entry "), text.index("CVE-\n")]
