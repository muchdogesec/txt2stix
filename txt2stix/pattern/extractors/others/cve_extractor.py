import re

from ..base_extractor import BaseExtractor


class CVEExtractor(BaseExtractor):
    """Extract CVE identifiers with four or more sequence digits."""

    name = "pattern_cve_id"
    prefix = r"\b[Cc][Vv][Ee]-"
    sequence = r"(?:[0-9]{4}|[1-9][0-9]{4,})\b"
    extraction_regex = rf"{prefix}[0-9]{{4}}-{sequence}"
    line_wrap = r"[ \t]*\r?\n[ \t]*"
    wrapped_identifier = re.compile(
        rf"{prefix}(?:{line_wrap})?(?P<year>[0-9]{{4}})-"
        rf"(?:{line_wrap})?(?P<sequence>{sequence})"
    )

    @classmethod
    def extract_extraction_from_text(cls, text: str):
        matches = super().extract_extraction_from_text(text)
        for match in matches:
            match["value"] = match["value"].upper()
        for match in cls.wrapped_identifier.finditer(text):
            evidence = match.group()
            if "\n" in evidence:
                matches.append({
                    "value": f"CVE-{match['year']}-{match['sequence']}",
                    "type": cls.name,
                    "version": cls.version,
                    "stix_mapping": cls.stix_mapping,
                    "start_index": match.start(),
                    "original_text": evidence,
                })
        return matches
