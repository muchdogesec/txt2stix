from __future__ import annotations
from datetime import UTC, datetime
import json
import os
import re
import uuid
from stix2.parsing import dict_to_stix2
from stix2 import HashConstant
from stix2.base import SCO_DET_ID_NAMESPACE
from stix2.v21.vocab import HASHING_ALGORITHM
from stix2.patterns import _HASH_REGEX as HASHING_ALGORITHM_2, StringConstant
from ipaddress import ip_address
from pathlib import PurePosixPath, PureWindowsPath
from phonenumbers import region_codes_for_country_code
import logging
from stix2extensions.tools import creditcard2stix, crypto2stix
from typing import TYPE_CHECKING

import requests
import validators

from txt2stix.pattern.extractors.others.phonenumber_extractor import (
    PhoneNumberExtractor,
)
from txt2stix.tlp_levels import TLP_LEVEL
from txt2stix.utils import validate_file_mimetype, validate_reg_key

if TYPE_CHECKING:
    from .bundler import txt2stixBundler

# from schwifty import IBAN

from .common import TXT2STIX_IDENTITY, TXT2STIX_MARKING, UUID_NAMESPACE, MinorException

from .retriever import resolve_catalog_name, retrieve_stix_objects
from .cve import CVE_MAPPING, normalize_cve_id, provisional_cve

logger = logging.getLogger("txt2stix.indicator")


class BadDataException(MinorException):
    pass


def validate_email(email_addr):
    _, domain_part = email_addr.rsplit("@", 1)
    return validators.domain(domain_part, consider_tld=True) and validators.email(
        email_addr
    )


def find_hash_type(value, name):
    for alg in HASHING_ALGORITHM + ["SHA-384"]:
        if alg.upper() in name.upper():
            return alg
    for _, alg in HASHING_ALGORITHM_2.values():
        try:
            HashConstant(value, alg)
            return alg
        except ValueError:
            pass
    return


class ParseObservableError(Exception):
    pass


def parse_path(pathstr):
    path = PureWindowsPath(pathstr)
    if pathstr == path.as_posix():
        path = PurePosixPath(pathstr)
    return path


def split_ip_port(ip_port: str):
    ip, _, port = ip_port.rpartition(":")
    ip = ip.replace("[", "").replace("]", "")  # remove the [] enclosuure if it's ipv6
    ip = ip_address(ip)

    return ip.exploded, int(port)


def get_country_code(number: str) -> str:
    phone = PhoneNumberExtractor.parse_phone_number(number)
    if phone:
        return region_codes_for_country_code(phone.country_code)[0]
    else:
        raise BadDataException("bad phone number")


def get_iban_details(number) -> tuple[str, str]:
    return number[:2], None


# STIX File requires a name or hash. A MIME mapping is optional. Keep
# extraction and domain detection rules unchanged for unclassified text.
_FILE_SUFFIXES = {
    ".cgi", ".dat", ".lnk", ".php", ".plist", ".ps1", ".pth", ".pyd",
    ".service", ".sys", ".tmp", ".vbs",
}
_DOTFILES = {".env", ".bashrc", ".profile", ".htaccess", ".gitignore", ".ds_store"}


def _file_properties(value, mapping):
    path = parse_path(value)
    if (
        not path.name or path.name in {".", ".."} or not path.name.strip()
        or value.endswith(("/", "\\"))
        or re.search(r"[\x00-\x1f\x7f]", value)
        or "://" in value
        or (mapping == "file" and path.name != value)
    ):
        raise BadDataException("invalid file name or path")
    mime = validate_file_mimetype(path.name.lower())
    if mime:
        return {"mime_type": mime}
    if path.suffix.lower() in _FILE_SUFFIXES or path.name.lower() in _DOTFILES:
        return {}
    raise BadDataException("unrecognized file extension")


def build_observables(
    bundler: txt2stixBundler, stix_mapping, indicator, extracted_value, extractor
):
    try:
        return _build_observables(
            bundler, stix_mapping, indicator, extracted_value, extractor
        )
    except BadDataException:
        raise
    except MinorException as e:
        raise BadDataException(str(e)) from e
    except requests.HTTPError as e:
        status = e.response.status_code if e.response is not None else "unknown"
        raise BadDataException(f"catalog lookup HTTP {status}") from e
    except requests.RequestException as e:
        raise BadDataException(f"catalog lookup failed ({type(e).__name__})") from e
    except Exception as e:
        raise BadDataException(f"observable conversion failed ({type(e).__name__})") from e


def _build_observables(
    bundler: txt2stixBundler, stix_mapping, indicator, extracted_value, extractor
):
    if stix_mapping == CVE_MAPPING and bundler.cve_lookup is not None:
        cve_id = normalize_cve_id(extracted_value)
        if cve_id in bundler.prefetched_cve_objects:
            vulnerability = bundler.prefetched_cve_objects[cve_id]
        else:
            vulnerability = bundler.cve_lookup(cve_id)
            bundler.prefetched_cve_objects[cve_id] = vulnerability
        if vulnerability is None:
            vulnerability = provisional_cve(cve_id, bundler.report)
        return [vulnerability], [vulnerability["id"]]

    if (
        stix_mapping == "vulmatch-cve-id"
        and isinstance(extracted_value, str)
        and extracted_value in bundler.prefetched_cve_objects
    ):
        prefetched = bundler.prefetched_cve_objects[extracted_value]
        retrieved_objects = [prefetched] if prefetched is not None else []
    elif stix_mapping in (
        "ctibutler-mitre-atlas-name", "ctibutler-disarm-name", "ctibutler-sector-name"
    ):
        retrieved_objects = resolve_catalog_name(stix_mapping, extracted_value)
    elif stix_mapping == "ctibutler-mitre-attack-enterprise-id":
        retrieved_objects = retrieve_stix_objects(
            stix_mapping, extracted_value, enterprise_attack_cache=bundler.enterprise_attack_cache,
        )
    else:
        retrieved_objects = retrieve_stix_objects(stix_mapping, extracted_value)
    if retrieved_objects:
        relatable = [sdo["id"] for sdo in retrieved_objects]
        if 'location' in stix_mapping:
            relatable = [retrieved_objects[0]['id']]
        return retrieved_objects, relatable
    if retrieved_objects == []:
        logger.warning(
            f"could not find `{stix_mapping}` with id=`{extracted_value}` in remote"
        )
        raise BadDataException(
            f"could not find `{stix_mapping}` with id=`{extracted_value}` in remote"
        )

    stix_objects = [indicator]

    if stix_mapping == "ipv4-addr":
        indicator["name"] = f"ipv4: {extracted_value}"
        indicator["pattern"] = f"[ ipv4-addr:value = { StringConstant(extracted_value) } ]"

        stix_objects.append(
            dict_to_stix2(
                {"type": "ipv4-addr", "spec_version": "2.1", "value": extracted_value}
            )
        )

        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {stix_objects[1]['value']}",
                external_references=indicator["external_references"],
            )
        )

    if stix_mapping == "ipv4-addr-port":
        extracted_value, port = split_ip_port(extracted_value)
        indicator["name"] = f"ipv4: {extracted_value}"
        indicator["pattern"] = f"[ ipv4-addr:value = { StringConstant(extracted_value) } ]"

        stix_objects.append(
            dict_to_stix2(
                {"type": "ipv4-addr", "spec_version": "2.1", "value": extracted_value}
            )
        )
        id = stix_objects[-1].id
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {stix_objects[1]['value']}",
            )
        )

        stix_objects.append(
            dict_to_stix2(
                {
                    "type": "network-traffic",
                    "spec_version": "2.1",
                    "dst_ref": id,
                    "dst_port": port,
                    "protocols": ["ipv4"],
                }
            )
        )

    if stix_mapping == "ipv6-addr":
        indicator["name"] = f"ipv6: {extracted_value}"
        indicator["pattern"] = f"[ ipv6-addr:value = { StringConstant(extracted_value) } ]"

        stix_objects.append(
            dict_to_stix2(
                {"type": "ipv6-addr", "spec_version": "2.1", "value": extracted_value}
            )
        )
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {stix_objects[1]['value']}",
                external_references=indicator["external_references"],
            )
        )

    if stix_mapping == "ipv6-addr-port":
        extracted_value, port = split_ip_port(extracted_value)
        indicator["name"] = f"ipv6: {extracted_value}"
        indicator["pattern"] = f"[ ipv6-addr:value = { StringConstant(extracted_value) } ]"

        stix_objects.append(
            dict_to_stix2(
                {"type": "ipv6-addr", "spec_version": "2.1", "value": extracted_value}
            )
        )
        id = stix_objects[-1].id
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {stix_objects[1]['value']}",
                external_references=indicator["external_references"],
            )
        )
        stix_objects.append(
            dict_to_stix2(
                {
                    "type": "network-traffic",
                    "spec_version": "2.1",
                    "dst_ref": id,
                    "dst_port": port,
                    "protocols": ["ipv6"],
                }
            )
        )

    if stix_mapping == "domain-name":
        q = validators.hostname(
            extracted_value,
            may_have_port=False,
            skip_ipv6_addr=True,
            skip_ipv4_addr=True,
        )
        if q != True:
            r = validators.domain(extracted_value, consider_tld=True)
            if r != True:
                raise BadDataException("invalid domain or hostname") from r
        indicator["name"] = f"Domain: {extracted_value}"
        indicator["pattern"] = f"[ domain-name:value = { StringConstant(extracted_value) } ]"

        stix_objects.append(
            dict_to_stix2(
                {"type": "domain-name", "spec_version": "2.1", "value": extracted_value}
            )
        )
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )

    if stix_mapping == "url":
        if (q := validators.url(extracted_value, simple_host=True)) and q != True:
            raise BadDataException("invalid url") from q
        # assert validators.url(extracted_value) == True
        indicator["name"] = f"URL: {extracted_value}"
        indicator["pattern"] = f"[ url:value = { StringConstant(extracted_value) } ]"

        stix_objects.append(
            dict_to_stix2(
                {"type": "url", "spec_version": "2.1", "value": extracted_value}
            )
        )
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )

    if stix_mapping in ("file", "directory-file"):
        file_properties = _file_properties(extracted_value, stix_mapping)

    if stix_mapping == "file":
        file = dict_to_stix2(
            {
                "type": "file",
                "spec_version": "2.1",
                "name": extracted_value,
                **file_properties,
            }
        )
        indicator["name"] = f"File name: {extracted_value}"
        indicator["pattern"] = f"[ file:name = { StringConstant(extracted_value) } ]"

        stix_objects.append(file)
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )

    if stix_mapping == "directory":
        indicator["name"] = f"Directory: {extracted_value}"
        indicator["pattern"] = f"[ directory:path = { StringConstant(extracted_value) } ]"

        stix_objects.append(
            dict_to_stix2(
                {"type": "directory", "spec_version": "2.1", "path": extracted_value}
            )
        )
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )

    if stix_mapping == "directory-file":
        path = parse_path(extracted_value)
        dir_obj = dict_to_stix2(
            {"type": "directory", "spec_version": "2.1", "path": str(path.parent)}
        )
        file = dict_to_stix2(
            {
                "type": "file",
                "spec_version": "2.1",
                "name": path.name,
                **file_properties,
                "parent_directory_ref": dir_obj.id,
            }
        )
        indicator["name"] = f"Directory File: {extracted_value}"
        indicator["pattern"] = (
            f"[ directory:path = { StringConstant(dir_obj.path) }  OR file:name = {StringConstant(file.name)}]"
        )

        stix_objects.append(dir_obj)
        stix_objects.append(file)
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                file.id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )
        return stix_objects, [file.id]

    if stix_mapping == "file-hash":
        file_hash_type = (
            find_hash_type(extracted_value, extractor.name) or extractor.slug
        )
        # this needs to be updated, maybe put hash_type in notes?
        indicator["name"] = f"{file_hash_type}: {extracted_value}"
        indicator["pattern"] = (
            f"[ file:hashes.'{file_hash_type}' = { StringConstant(extracted_value) } ]"
        )
        stix_objects[0] = dict_to_stix2(indicator, allow_custom=True)

        stix_objects.append(
            dict_to_stix2(
                {
                    "type": "file",
                    "spec_version": "2.1",
                    "hashes": {file_hash_type: extracted_value},
                },
                allow_custom=True,
            )
        )
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )

    if stix_mapping == "email-addr":
        q = validate_email(extracted_value)
        if q != True:
            raise BadDataException("invalid email") from q
        indicator["name"] = f"Email Address: {extracted_value}"
        indicator["pattern"] = f"[ email-addr:value = { StringConstant(extracted_value) } ]"

        stix_objects.append(
            dict_to_stix2(
                {"type": "email-addr", "spec_version": "2.1", "value": extracted_value}
            )
        )
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )

    if stix_mapping == "mac-addr":
        q = validators.mac_address(extracted_value)
        if q != True:
            raise BadDataException("invalid email") from q
        indicator["name"] = f"MAC Address: {extracted_value}"
        indicator["pattern"] = f"[ mac-addr:value = { StringConstant(extracted_value) } ]"

        stix_objects.append(
            dict_to_stix2(
                {"type": "mac-addr", "spec_version": "2.1", "value": extracted_value}
            )
        )
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )

    if stix_mapping == "windows-registry-key":
        if not validate_reg_key(extracted_value):
            raise BadDataException("Invalid registry key")
        indicator["name"] = f"Windows Registry Key: {extracted_value}"
        indicator["pattern"] = (
            f"[ windows-registry-key:key = { StringConstant(extracted_value) } ]"
        )

        stix_objects.append(
            dict_to_stix2(
                {
                    "type": "windows-registry-key",
                    "spec_version": "2.1",
                    "key": extracted_value,
                }
            )
        )
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )

    if stix_mapping == "user-agent":
        indicator["name"] = f"User Agent: {extracted_value}"
        indicator["pattern"] = f"[ user-agent:value = { StringConstant(extracted_value) } ]"

        stix_objects.append(
            dict_to_stix2(
                {"type": "user-agent", "spec_version": "2.1", "value": extracted_value}
            )
        )
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )

    if stix_mapping == "autonomous-system":
        match = re.search(r"\d+", extracted_value)
        if not match:
            raise BadDataException(
                f"AS Number must contain a number, got `{extracted_value}`"
            )
        extracted_value = int(match.group(0))
        assert (
            extracted_value >= 1 and extracted_value <= 65535
        ), "AS Number must be between 1 and 65535"
        indicator["name"] = f"AS{extracted_value}"
        indicator["pattern"] = (
            f"[ autonomous-system:number = { extracted_value } ]"
        )

        stix_objects.append(
            dict_to_stix2(
                {
                    "type": "autonomous-system",
                    "spec_version": "2.1",
                    "number": extracted_value,
                }
            )
        )
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )

    if stix_mapping == "cryptocurrency-wallet":
        # ASSUMPTION: always BTC
        # TODO: parse crypto types

        currency_symbol = "BTC"
        btc2stix = crypto2stix.BTC2Stix()
        indicator["name"] = f"{currency_symbol} Wallet: {extracted_value}"
        indicator["pattern"] = (
            f"[ cryptocurrency-wallet:value = { StringConstant(extracted_value) } ]"
        )
        wallet_obj, *other_objects = btc2stix.process_wallet(
            extracted_value, wallet_only=True, transactions_only=False
        )

        stix_objects.append(wallet_obj)
        stix_objects.extend(other_objects)
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                wallet_obj.id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )
        return stix_objects, [wallet_obj.id]

    if stix_mapping == "cryptocurrency-transaction":
        # ASSUMPTION: always BTC
        # TODO: do something about this
        currency_symbol = "BTC"
        btc2stix = crypto2stix.BTC2Stix()
        txn_object, *other_objects = btc2stix.process_transaction(extracted_value)
        indicator["name"] = f"{currency_symbol} Transaction: {extracted_value}"
        indicator["pattern"] = (
            f"[ cryptocurrency-transaction:value = { StringConstant(extracted_value) } ]"
        )

        stix_objects.append(txn_object)
        stix_objects.extend(other_objects)
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                txn_object.id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )

        return stix_objects, [txn_object.id]

    if stix_mapping == "cryptocurrency-wallet-with-transaction":
        # ASSUMPTION: always BTC
        # TODO: parse crypto types

        currency_symbol = "BTC"
        btc2stix = crypto2stix.BTC2Stix()
        indicator["name"] = f"{currency_symbol} Wallet: {extracted_value}"
        indicator["pattern"] = (
            f"[ cryptocurrency-wallet:value = { StringConstant(extracted_value) } ]"
        )
        wallet_obj, *other_objects = btc2stix.process_wallet(
            extracted_value, wallet_only=False, transactions_only=True
        )

        stix_objects.append(wallet_obj)
        stix_objects.extend(other_objects)
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                wallet_obj.id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )
        return stix_objects, [wallet_obj.id]
    if stix_mapping == "payment-card":
        # TODO
        card_type = extractor.name
        if "Bank Card" in extractor.name:
            card_type = extractor.name.split("Bank Card ")[1]

        extracted_value = extracted_value.replace("-", "").replace(" ", "")
        indicator["id"] = bundler.indicator_id_from_value(extracted_value, stix_mapping)
        card_object, *other_objects = creditcard2stix.create_objects(
            {"card_number": extracted_value}, os.getenv("BIN_LIST_API_KEY", "")
        )
        stix_objects.append(card_object)
        stix_objects.extend(other_objects)

        if card_object.get("scheme"):
            card_type = card_object["scheme"]

        indicator["name"] = f"{card_type}: {extracted_value}"
        indicator["pattern"] = f"[ payment-card:value = { StringConstant(extracted_value) } ]"

        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                card_object["id"],
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )
        return stix_objects, [card_object["id"]]

    if stix_mapping == "bank-account":
        q = validators.iban(extracted_value)
        if q != True:
            raise BadDataException("invalid iban number") from q
        indicator["name"] = f"Bank account: {extracted_value}"
        indicator["pattern"] = f"[ bank-account:iban = { StringConstant(extracted_value) } ]"
        extracted_value = extracted_value.replace("-", "").replace(" ", "")

        country_code, bank_code = get_iban_details(extracted_value)
        location = retrieve_stix_objects("ctibutler-location", country_code)[0]
        stix_objects.append(location)

        bank_acc = dict_to_stix2(
            {
                "type": "bank-account",
                "spec_version": "2.1",
                "iban": extracted_value,
                "country_ref": location["id"],
            }
        )

        stix_objects.append(bank_acc)
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                bank_acc.id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )
        return stix_objects, [bank_acc.id]

    if stix_mapping == "phone-number":
        country_code = get_country_code(extracted_value)
        if not country_code:
            raise BadDataException("parse phone number failed")
        indicator["name"] = f"Phone Number: {extracted_value}"
        indicator["pattern"] = f"[ phone-number:value = { StringConstant(extracted_value) }"
        if country_code:
            indicator["pattern"] += f" AND phone-number:country = '{country_code}' "
        indicator["pattern"] += " ]"

        stix_objects.append(
            dict_to_stix2(
                {
                    "type": "phone-number",
                    "spec_version": "2.1",
                    "value": extracted_value,
                    "country": country_code,
                }
            )
        )
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )

    if stix_mapping == "process":
        indicator["name"] = f"Process: {extracted_value}"
        indicator["pattern"] = f"[ process:command_line = { StringConstant(extracted_value) } ]"

        stix_objects.append(
            dict_to_stix2(
                {
                    "id": "process--" + str(uuid.uuid5(SCO_DET_ID_NAMESPACE, json.dumps({"command_line": extracted_value}))),
                    "type": "process",
                    "spec_version": "2.1",
                    "command_line": extracted_value,
                }
            )
        )
        stix_objects.append(
            bundler.new_relationship(
                indicator["id"],
                stix_objects[1].id,
                "related-to",
                description=f"STIX pattern contains {extracted_value}",
                external_references=indicator["external_references"],
            )
        )

    _id_part = str(
        uuid.uuid5(
            UUID_NAMESPACE,
            f"txt2stix+{str(extracted_value).title()}",
        )
    )
    _date = datetime(2020, 1, 1, tzinfo=UTC)
    marking_refs = [
        TLP_LEVEL.CLEAR.value.id,
        TXT2STIX_MARKING.id
    ]
    external_refs = None

    if stix_mapping == "attack-pattern":
        stix_objects = [
            dict_to_stix2(
                {
                    "type": "attack-pattern",
                    "id": stix_mapping + "--" + _id_part,
                    "spec_version": "2.1",
                    "created_by_ref": TXT2STIX_IDENTITY.id,
                    "created": _date,
                    "modified": _date,
                    "name": extracted_value,
                    "external_references": external_refs,
                    "object_marking_refs": marking_refs,
                }
            )
        ]

    if stix_mapping == "campaign":
        stix_objects = [
            dict_to_stix2(
                {
                    "type": "campaign",
                    "id": stix_mapping + "--" + _id_part,
                    "spec_version": "2.1",
                    "created_by_ref": TXT2STIX_IDENTITY.id,
                    "created": _date,
                    "modified": _date,
                    "name": extracted_value,
                    "external_references": external_refs,
                    "object_marking_refs": marking_refs,
                }
            )
        ]

    if stix_mapping == "course-of-action":
        stix_objects = [
            dict_to_stix2(
                {
                    "type": "course-of-action",
                    "id": stix_mapping + "--" + _id_part,
                    "spec_version": "2.1",
                    "created_by_ref": TXT2STIX_IDENTITY.id,
                    "created": _date,
                    "modified": _date,
                    "name": extracted_value,
                    "external_references": external_refs,
                    "object_marking_refs": marking_refs,
                }
            )
        ]

    if stix_mapping == "infrastructure":
        stix_objects = [
            dict_to_stix2(
                {
                    "type": "infrastructure",
                    "id": stix_mapping + "--" + _id_part,
                    "spec_version": "2.1",
                    "created_by_ref": TXT2STIX_IDENTITY.id,
                    "created": _date,
                    "modified": _date,
                    "name": extracted_value,
                    "infrastructure_types": ["unknown"],
                    "external_references": external_refs,
                    "object_marking_refs": marking_refs,
                }
            )
        ]

    if stix_mapping == "intrusion-set":
        stix_objects = [
            dict_to_stix2(
                {
                    "type": "intrusion-set",
                    "id": stix_mapping + "--" + _id_part,
                    "spec_version": "2.1",
                    "created_by_ref": TXT2STIX_IDENTITY.id,
                    "created": _date,
                    "modified": _date,
                    "name": extracted_value,
                    "external_references": external_refs,
                    "object_marking_refs": marking_refs,
                }
            )
        ]

    if stix_mapping == "malware":
        stix_objects = [
            dict_to_stix2(
                {
                    "type": "malware",
                    "id": stix_mapping + "--" + _id_part,
                    "spec_version": "2.1",
                    "created_by_ref": TXT2STIX_IDENTITY.id,
                    "created": _date,
                    "modified": _date,
                    "name": extracted_value,
                    "malware_types": ["unknown"],
                    "is_family": True,
                    "external_references": external_refs,
                    "object_marking_refs": marking_refs,
                }
            )
        ]

    if stix_mapping == "threat-actor":
        stix_objects = [
            dict_to_stix2(
                {
                    "type": "threat-actor",
                    "id": stix_mapping + "--" + _id_part,
                    "spec_version": "2.1",
                    "created_by_ref": TXT2STIX_IDENTITY.id,
                    "created": _date,
                    "modified": _date,
                    "name": extracted_value,
                    "threat_actor_types": ["unknown"],
                    "external_references": external_refs,
                    "object_marking_refs": marking_refs,
                }
            )
        ]

    if stix_mapping == "tool":
        stix_objects = [
            dict_to_stix2(
                {
                    "type": "tool",
                    "id": stix_mapping + "--" + _id_part,
                    "spec_version": "2.1",
                    "created_by_ref": TXT2STIX_IDENTITY.id,
                    "created": _date,
                    "modified": _date,
                    "name": extracted_value,
                    "tool_types": ["unknown"],
                    "external_references": external_refs,
                    "object_marking_refs": marking_refs,
                }
            )
        ]

    if stix_mapping.startswith("identity"):
        _class = "unspecified"
        if stix_mapping == "identity-company-name":
            _class = "organization"
        stix_objects = [
            dict_to_stix2(
                {
                    "type": "identity",
                    "spec_version": "2.1",
                    "created_by_ref": TXT2STIX_IDENTITY.id,
                    "created": _date,
                    "modified": _date,
                    "id": "identity--" + _id_part,
                    "name": extracted_value,
                    "identity_class": _class,
                    "external_references": external_refs,
                    "object_marking_refs": marking_refs,
                }
            )
        ]

    RELATABLE = [
        "ipv4-addr",
        "ipv6-addr",
        "domain-name",
        "url",
        "file",
        "directory",
        "directory",
        "file",
        "email-addr",
        "mac-addr",
        "windows-registry-key",
        "autonomous-system",
        "user-agent",
        "cryptocurrency-wallet",
        "cryptocurrency-transaction",
        "payment-card",
        "bank-account",
        "phone-number",
        "process",
        "attack-pattern",
        "campaign",
        "course-of-action",
        "infrastructure",
        "intrusion-set",
        "malware",
        "threat-actor",
        "tool",
        "identity",
        "location",
    ]
    relationships = []
    for i, indicator in enumerate(stix_objects):
        if isinstance(indicator, dict):
            indicator = dict_to_stix2(indicator)
            stix_objects[i] = indicator
        if indicator.type in RELATABLE:
            relationships.append(indicator.id)

    return stix_objects, relationships
