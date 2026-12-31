import logging
from stix2 import (
    Identity,
    MarkingDefinition,
    Bundle,
)
from stix2.exceptions import STIXError
from stix2.parsing import dict_to_stix2, parse as parse_stix
from stix2.serialization import serialize
from stix2validator.v21.shoulds import relationships_strict
import hashlib
from stix2 import (
    v21,
)
import requests


from .common import (
    UUID_NAMESPACE,
    MinorException,
    TXT2STIX_IDENTITY,
    TXT2STIX_MARKING,
    CISA_IDENTITY,
)
from datetime import UTC, datetime as dt
import uuid
import json
from .indicator import build_observables
from .retriever import STIXObjectRetriever, prefetch_cve_objects
from .tlp_levels import TLP_LEVEL, TLP_2_0_EXTENSION_DEFINITION
from .admiralty import (
    ADMIRALTY_INFORMATION_CREDIBILITY,
    ADMIRALTY_SOURCE_RELIABILITY,
)
from .pap_levels import PAP_LEVEL


logger = logging.getLogger("txt2stix.stix")

class txt2stixBundler:
    EXTENSION_MAPPING = {
        "user-agent": None,
        "cryptocurrency-wallet": None,
        "cryptocurrency-transaction": None,
        "payment-card": None,
        "bank-account": None,
        "phone-number": None,
        "weakness": None,
        "procedure": None,
    }
    EXTENSION_DEFINITION_BASE_URL = "https://raw.githubusercontent.com/muchdogesec/stix2extensions/main/automodel_generated/extension-definitions"
    ATTACK_FLOW_SMO_URL = "https://github.com/muchdogesec/stix2extensions/raw/refs/heads/main/remote-definitions/attack-flow.json"
    report = None
    identity = None
    object_marking_refs = []
    uuid = None
    default_identity = TXT2STIX_IDENTITY
    default_marking = TXT2STIX_MARKING
    cve_lookup = None

    def __init__(
        self,
        name,
        identity,
        tlp_level,
        description,
        confidence,
        extractors,
        labels,
        report_id=None,
        created=None,
        external_references=None,
        modified=None,
        admiralty_source_reliability=None,
        admiralty_information_credibility=None,
        pap_level=None,
    ) -> None:
        # Extraction IDs repeat between reports handled by the same worker.
        self.id_map = {}
        self.id_value_map = {}
        self._flow_objects = []
        self.observables_processed = 0
        self.created = created or dt.now(tz=UTC)
        self.all_extractors = extractors
        self.identity = identity or self.default_identity
        self.tlp_level = TLP_LEVEL.get(tlp_level)
        self.admiralty_source_reliability = (
            ADMIRALTY_SOURCE_RELIABILITY.get(admiralty_source_reliability)
            if admiralty_source_reliability is not None
            else None
        )
        self.admiralty_information_credibility = (
            ADMIRALTY_INFORMATION_CREDIBILITY.get(
                admiralty_information_credibility
            )
            if admiralty_information_credibility is not None
            else None
        )
        self.pap_level = (
            PAP_LEVEL.get(pap_level) if pap_level is not None else None
        )
        self.summary = ""
        if report_id:
            self.uuid = report_id
        else:
            self.uuid = str(
                uuid.uuid5(UUID_NAMESPACE, f"{self.identity.id}+{self.created}+{name}")
            )
        external_references = external_references or []
        labels = labels or []

        self.job_id = f"report--{self.uuid}"
        self.report_md5 = hashlib.md5(description.encode()).hexdigest()
        self.report = dict(
            type="report",
            spec_version="2.1",
            created_by_ref=self.identity.id,
            name=name,
            id=self.job_id,
            description=description,
            object_refs=[
            ],
            created=self.created,
            modified=modified or self.created,
            object_marking_refs=[self.tlp_level.value.id],
            labels=labels,
            published=self.created,
            external_references=[
                {
                    "source_name": "txt2stix_report_id",
                    "external_id": self.uuid,
                },
                {
                    "source_name": "txt2stix_report_md5",
                    "description": self.report_md5,
                },
            ]
            + external_references,
            confidence=confidence,
        )
        self.prefetched_cve_objects = {}
        self.imported_cve_objects = {}
        self.enterprise_attack_cache = {}
        self.added_objects = set()
        self.set_defaults()

    def set_defaults(self):
        # self.value.extend(TLP_LEVEL.values()) # adds all tlp levels
        self.bundle = Bundle(
            objects=[self.tlp_level.value],
            id=f"bundle--{self.uuid}",
        )

        self.bundle.objects.extend([self.default_marking, self.identity])
        self.add_tlp_extension_objects()
        self.set_admiralty_defaults(self.admiralty_source_reliability, self.admiralty_information_credibility)
        self.set_pap_default(self.pap_level)
        self.bundle.objects.append(self.report)
        # add default STIX 2.1 marking definition for txt2stix
        self.report["object_marking_refs"].append(self.default_marking.id)

    def add_tlp_extension_objects(self):
        for obj in (TLP_2_0_EXTENSION_DEFINITION, CISA_IDENTITY):
            if obj.id not in self.added_objects:
                self.added_objects.add(obj.id)
                self.bundle.objects.append(obj)

    def set_admiralty_defaults(self, source_reliability, information_credibility):
        self.admiralty_markings = []
        for marking in [source_reliability, information_credibility]:
            if marking is None:
                continue
            self.report["object_marking_refs"].append(marking.value.id)
            self.admiralty_markings.append(marking.value)
            for obj in marking.objects:
                if obj.id not in self.added_objects:
                    self.added_objects.add(obj.id)
                    self.bundle.objects.append(obj)

    def set_pap_default(self, pap_level):
        self.pap_marking = None
        if pap_level is None:
            return
        self.pap_marking = pap_level.value
        self.report["object_marking_refs"].append(self.pap_marking.id)
        for obj in pap_level.objects:
            if obj.id not in self.added_objects:
                self.added_objects.add(obj.id)
                self.bundle.objects.append(obj)
    
    def add_extension(self, object):
        _type = object["type"]
        if _type not in self.EXTENSION_MAPPING:
            return
        extension = self.EXTENSION_MAPPING[_type]
        if extension is None:
            if isinstance(object, v21._Observable):
                url = self.EXTENSION_DEFINITION_BASE_URL + f"/scos/{_type}.json"
            elif isinstance(object, v21._DomainObject):
                url = self.EXTENSION_DEFINITION_BASE_URL + f"/sdos/{_type}.json"
            else:
                raise Exception(
                    f"Unknown custom object object.type = {_type}, {type(object)=}"
                )
            logger.info(f'getting extension definition for "{_type}" from `{url}`')
            extension = self.load_stix_object_from_url(url)
            self.EXTENSION_MAPPING[_type] = extension
        self.add_ref(extension, is_report_object=False)

    @staticmethod
    def load_stix_object_from_url(url):
        resp = requests.get(url)
        return dict_to_stix2(resp.json())

    def add_ref(self, sdo, is_report_object=True):
        self.add_extension(sdo)
        sdo_id = sdo["id"]
        if sdo_id not in self.added_objects:
            self.added_objects.add(sdo_id)
            if is_report_object:
                self.report["object_refs"].append(sdo_id)
            self.bundle.objects.append(sdo)

        sdo_value = ""
        for key in [
            "name",
            "value",
            "path",
            "key",
            "string",
            "number",
            "iban_number",
            "address",
            "hashes",
        ]:
            if v := sdo.get(key):
                sdo_value = v
                break
        else:
            if refs := sdo.get("external_references", []):
                sdo_value = refs[0]["external_id"]
            else:
                sdo_value = "{NOTEXTRACTED}"

        self.id_value_map[sdo_id] = sdo_value

    def add_indicator(self, extracted_dict, add_standard_relationship):
        extractor = self.all_extractors[extracted_dict["type"]]
        stix_mapping = extractor.stix_mapping
        extracted_value = extracted_dict["value"]
        extracted_id = extracted_dict["id"]

        if extracted_value is None or extracted_value == "":
            raise MinorException(f"extracted value is empty")

        indicator = self.new_indicator(extractor, stix_mapping, extracted_value)
        # set id so it doesn''t need to be created in build_observables
        if extracted_dict.get("indexes"):
            indicator["external_references"].append(
                dict(
                    source_name="indexes",
                    description=json.dumps(extracted_dict["indexes"]),
                )
            )
        objects, related_refs = build_observables(
            self, stix_mapping, indicator, extracted_dict["value"], extractor
        )
        if not objects:
            raise MinorException(
                f"build observable returns {objects} from extraction: {extracted_dict}"
            )

        for sdo in objects:
            sdo = parse_stix(sdo, allow_custom=True)
            self.add_ref(sdo)

        if stix_mapping == "vulmatch-cve-id":
            cve = objects[0]
            if cve.get("type") == "vulnerability" and not cve.get("x_txt2stix_provisional"):
                self.imported_cve_objects[cve["id"]] = cve

        # Only publish the mapping after every endpoint has been added.
        self.id_map[extracted_id] = related_refs
        if stix_mapping == "vulmatch-cve-id" and self.cve_lookup is not None:
            extracted_dict["cve_object_id"] = objects[0]["id"]
            extracted_dict["cve_provisional"] = objects[0].get(
                "x_txt2stix_provisional", False
            )

    def new_indicator(self, extractor, stix_mapping, extracted_value):
        indicator = {
            "type": "indicator",
            "id": self.indicator_id_from_value(extracted_value, stix_mapping),
            "spec_version": "2.1",
            "created_by_ref": self.report["created_by_ref"],
            "created": self.report["created"],
            "modified": self.report["modified"],
            "indicator_types": ["unknown"],
            "name": extracted_value,
            "pattern_type": "stix",
            "pattern": f"[ {stix_mapping}:value = { repr(extracted_value) } ]",
            "valid_from": self.report["created"],
            "object_marking_refs": self.report["object_marking_refs"],
            "external_references": [
                {
                    "source_name": "txt2stix_report_id",
                    "external_id": self.uuid,
                },
                {
                    "source_name": "txt2stix_extraction_type",
                    "description": f"{extractor.slug}_{extractor.version}",
                },
            ],
        }

        return indicator

    def add_ai_relationship(self, gpt_out):
        if gpt_out["source_ref"] == gpt_out["target_ref"]:
            return
        for source_ref in self.id_map.get(gpt_out["source_ref"], []):
            for target_ref in self.id_map.get(gpt_out["target_ref"], []):
                if source_ref == target_ref:
                    continue
                self.add_standard_relationship(
                    source_ref,
                    target_ref,
                    gpt_out["relationship_type"],
                )

    def add_standard_relationship(self, source_ref, target_ref, relationship_type):
        descriptor = " ".join(relationship_type.split("-"))
        self.add_ref(
            self.new_relationship(
                source_ref,
                target_ref,
                relationship_type,
                description=f"{self.id_value_map.get(source_ref, source_ref)} {descriptor} {self.id_value_map.get(target_ref, target_ref)}",
            )
        )

    def new_relationship(
        self,
        source_ref,
        target_ref,
        relationship_type,
        description=None,
        external_references=None,
    ):
        relationship = dict(
            id="relationship--"
            + str(
                uuid.uuid5(
                    UUID_NAMESPACE, f"{relationship_type}+{source_ref}+{target_ref}"
                )
            ),
            type="relationship",
            spec_version="2.1",
            source_ref=source_ref,
            target_ref=target_ref,
            relationship_type=relationship_type,
            created_by_ref=self.report["created_by_ref"],
            created=self.report["created"],
            description=description,
            modified=self.report["modified"],
            object_marking_refs=self.report["object_marking_refs"],
            external_references=external_references
            or [
                {
                    "source_name": "txt2stix_report_id",
                    "external_id": self.uuid,
                }
            ],
        )
        error = relationships_strict(relationship)
        if error:
            relationship["relationship_type"] = "related-to"
            logger.debug(error)
        return parse_stix(relationship, allow_custom=True)

    def add_cve_metadata(self):
        """Complete imported CVE metadata without changing extracted endpoint mappings."""
        attempted = set()
        retriever = None
        for cve in self.imported_cve_objects.values():
            refs = set(cve.get("object_marking_refs", ()))
            if creator := cve.get("created_by_ref"):
                refs.add(creator)
            missing = refs - self.added_objects - attempted
            if not missing:
                continue
            attempted.update(missing)
            try:
                if retriever is None:
                    try:
                        retriever = STIXObjectRetriever("vulmatch")
                    except KeyError:
                        return
                objects = retriever.get_cve_metadata(cve, missing)
                parsed = [parse_stix(obj, allow_custom=True) for obj in objects]
            except (requests.RequestException, STIXError, KeyError, TypeError, ValueError) as error:
                logger.debug("Could not resolve CVE metadata (%s)", type(error).__name__)
                continue
            for obj in parsed:
                self.add_ref(obj, is_report_object=False)

    def to_json(self):
        self.add_cve_metadata()
        report_index = self.bundle.objects.index(self.report)
        if not self.report['object_refs']:
            self.report['object_refs'] = [self.identity['id']]
        self.bundle.objects[report_index] = parse_stix(self.report, allow_custom=True)
        return serialize(self.bundle, indent=4)

    def process_observables(self, extractions, add_standard_relationship=False):
        extractions = list(extractions)
        self.prefetched_cve_objects.update(prefetch_cve_objects(
            ex["value"] for ex in extractions
            if isinstance(ex, dict) and ex.get("stix_mapping") == "vulmatch-cve-id"
            and isinstance(ex.get("value"), str)
            and ex["value"] not in self.prefetched_cve_objects
        ))
        for ex in extractions:
            try:
                ex["id"] = ex.get("id", f"ex_{self.observables_processed}")
                self.observables_processed += 1
                self.add_indicator(ex, add_standard_relationship)
            except Exception as e:
                logger.debug(
                    f"ran into exception while processing observable `{ex}`. {e}",
                    exc_info=True,
                )
                ex["error"] = str(e)

    def process_relationships(self, observables):
        for relationship in observables:
            try:
                self.add_ai_relationship(relationship)
            except Exception as e:
                logger.debug(
                    f"ran into exception while processing relationship `{relationship}`",
                    stack_info=True,
                )

    def indicator_id_from_value(self, value, stix_mapping):
        return "indicator--" + str(
            uuid.uuid5(
                UUID_NAMESPACE,
                f"txt2stix+{self.identity['id']}+{self.report_md5}+{stix_mapping}+{value}",
            )
        )

    def add_summary(self, summary, ai_summary_provider):
        self.report["external_references"].append(
            dict(
                source_name="txt2stix_ai_summary",
                external_id=ai_summary_provider,
                description=summary,
            )
        )
        self.summary = summary

    @property
    def flow_objects(self):
        return self._flow_objects

    @flow_objects.setter
    def flow_objects(self, objects):
        smo_objects = self.load_stix_object_from_url(self.ATTACK_FLOW_SMO_URL)["objects"]
        objects.extend(smo_objects)
        for obj in objects:
            if obj["id"] == self.report["id"]:
                continue
            is_report_object = obj["type"] not in ["extension-definition", "identity"]
            self.add_ref(obj, is_report_object=is_report_object)
        self._flow_objects = objects
