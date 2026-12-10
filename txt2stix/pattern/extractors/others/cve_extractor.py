import re

from ..base_extractor import BaseExtractor


class CVEExtractor(BaseExtractor):
    """
    A class for extracting Common Vulnerabilities and Exposures (CVE) identifiers from text using a regular expression.

    Attributes:
        name (str): The name of the extractor, set to "cve".
        extraction_regex (str): The regular expression pattern used for extracting CVE identifiers from the text.
    """

    name = "pattern_cve_id"
    extraction_regex = r'\bCVE-\d{4}-\d{4,5}\b'

    wrapped_identifier = re.compile(
        r"^CVE-(?:\r?\n[ \t]*)?(?P<year>\d{4})-"
        r"(?:\r?\n[ \t]*)?(?P<sequence>\d{4,5})\b",
        re.MULTILINE,
    )

    @classmethod
    def extract_extraction_from_text(cls, text):
        extractions = super().extract_extraction_from_text(text)
        for match in cls.wrapped_identifier.finditer(text):
            evidence = match.group()
            if "\n" in evidence:
                extractions.append({
                    "value": f"CVE-{match['year']}-{match['sequence']}",
                    "type": cls.name,
                    "version": cls.version,
                    "stix_mapping": cls.stix_mapping,
                    "start_index": match.start(),
                    "original_text": evidence,
                })
        return extractions
