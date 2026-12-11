from ..base_extractor import BaseExtractor


class CVEExtractor(BaseExtractor):
    """Extract CVE identifiers with four or more sequence digits."""

    name = "pattern_cve_id"
    extraction_regex = r"\b[Cc][Vv][Ee]-[0-9]{4}-(?:[0-9]{4}|[1-9][0-9]{4,})\b"

    @classmethod
    def extract_extraction_from_text(cls, text: str):
        matches = super().extract_extraction_from_text(text)
        for match in matches:
            match["value"] = match["value"].upper()
        return matches
