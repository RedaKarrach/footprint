"""What a phone number says on its own, with no network: country, area, carrier,
line type, time zone, and the formats people write it in (which the search and
dork modules reuse).
"""

from __future__ import annotations

import phonenumbers
from phonenumbers import NumberParseException, PhoneNumberType, carrier, geocoder
from phonenumbers import timezone as pn_timezone

from footprint.collectors import Context
from footprint.findings import Confidence, Finding, Pivot
from footprint.target import Target

NAME = "phone"
DESCRIPTION = "Country, area, carrier, line type and formats of the phone number (offline)"
OFFLINE = True
PIVOT = False

TYPES = {
    PhoneNumberType.MOBILE: "mobile",
    PhoneNumberType.FIXED_LINE: "fixed line",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed line or mobile",
    PhoneNumberType.TOLL_FREE: "toll free",
    PhoneNumberType.PREMIUM_RATE: "premium rate",
    PhoneNumberType.SHARED_COST: "shared cost",
    PhoneNumberType.VOIP: "VoIP",
    PhoneNumberType.PERSONAL_NUMBER: "personal number",
    PhoneNumberType.PAGER: "pager",
    PhoneNumberType.UAN: "universal access number",
    PhoneNumberType.VOICEMAIL: "voicemail",
    PhoneNumberType.UNKNOWN: "unknown",
}


def parse(raw: str, country: str | None) -> phonenumbers.PhoneNumber | None:
    for region in (country, None, "US"):
        try:
            num = phonenumbers.parse(raw, region)
        except NumberParseException:
            continue
        if phonenumbers.is_possible_number(num):
            return num
    return None


def formats(num: phonenumbers.PhoneNumber) -> dict[str, str]:
    e164 = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164)
    intl = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    national = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.NATIONAL)
    out = {
        "e164": e164,
        "international": intl,
        "national": national,
        "digits": e164.lstrip("+"),
        "national_digits": "".join(ch for ch in national if ch.isdigit()),
        "rfc3966": phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.RFC3966),
    }
    out["international_dashed"] = intl.replace(" ", "-")
    out["national_dashed"] = national.replace(" ", "-").replace("(", "").replace(")", "")
    return out


def search_variants(num: phonenumbers.PhoneNumber) -> list[str]:
    """The spellings of the number worth putting in a search box, most common first."""
    f = formats(num)
    seen: list[str] = []
    for v in (f["international"], f["national"], f["e164"], f["international_dashed"], f["national_dashed"], f["digits"]):
        if v and v not in seen:
            seen.append(v)
    return seen


def applies(target: Target) -> bool:
    return bool(target.phone)


async def run(target: Target, ctx: Context) -> list[Finding]:
    assert target.phone
    num = parse(target.phone, target.country)
    if num is None:
        return [
            Finding(
                "phone",
                "Could not parse the number",
                target.phone,
                "phone",
                Confidence.INFO,
                "Give it in international form (+country...) or pass --country with the two-letter code.",
            )
        ]
    valid = phonenumbers.is_valid_number(num)
    region = phonenumbers.region_code_for_number(num) or (target.country or "")
    country = geocoder.country_name_for_number(num, "en") or region
    area = geocoder.description_for_number(num, "en")
    if area == country:
        area = ""
    operator = carrier.name_for_number(num, "en")
    line = TYPES.get(phonenumbers.number_type(num), "unknown")
    zones = list(pn_timezone.time_zones_for_number(num))
    fmt = formats(num)

    details = {
        "valid": valid,
        "country": country,
        "region": region,
        "area": area,
        "carrier": operator,
        "line_type": line,
        "timezones": zones,
        "formats": fmt,
        "search_variants": search_variants(num),
    }
    findings = [
        Finding(
            "phone",
            "Number",
            fmt["e164"],
            "phone",
            Confidence.CONFIRMED,
            f"{'valid' if valid else 'NOT a valid'} {line} number in {country}",
            details,
            pivots=[Pivot("location", area or country, Confidence.STRONG)] if (area or country) else [],
        ),
        Finding("phone", "Country", f"{country} ({region})", "phone", Confidence.CONFIRMED, "from the country code"),
        Finding("phone", "Line type", line, "phone", Confidence.CONFIRMED, "from the number range"),
    ]
    if area:
        findings.append(Finding("phone", "Area", area, "phone", Confidence.CONFIRMED, "from the number prefix; mobile prefixes give a country, landlines a city"))
    if operator:
        findings.append(
            Finding(
                "phone",
                "Carrier",
                operator,
                "phone",
                Confidence.CONFIRMED,
                "the operator the range was allocated to; a ported number may be with another one now",
            )
        )
    if zones:
        findings.append(Finding("phone", "Time zone", ", ".join(zones), "phone", Confidence.CONFIRMED, "where the number is from, not necessarily where the phone is"))
    findings.append(
        Finding(
            "phone",
            "Formats",
            " | ".join(search_variants(num)),
            "phone",
            Confidence.INFO,
            "the spellings footprint searches for; try them in any search box",
        )
    )
    return findings
