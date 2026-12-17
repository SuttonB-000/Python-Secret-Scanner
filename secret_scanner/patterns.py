"""Load secret patterns from the packaged JSON catalog."""

from dataclasses import dataclass
from importlib.resources import files
import json
import re
from typing import Any


@dataclass(frozen=True)
class SecretPattern:
    """A named expression that identifies a likely secret in text."""

    name: str
    regex: re.Pattern[str]
    required_prefix: str | None
    prefix_case_insensitive: bool


# These catalog entries identify public client-side identifiers, not secrets.
_NON_SECRET_PATTERN_IDS = {
    "google-oauth-client-id",
    "stripe-publishable-key",
    "braintree-tokenization-key",
}


def _literal_prefix(expression: str) -> tuple[str | None, bool]:
    """Extract a guaranteed literal prefix for a safe line prefilter."""

    case_insensitive = expression.startswith("(?i)")
    if case_insensitive:
        expression = expression[4:]

    index = 0
    prefix: list[str] = []
    while index < len(expression):
        char = expression[index]
        if char == "\\":
            if expression.startswith(r"\b", index):
                index += 2
                continue
            if index + 1 < len(expression) and expression[index + 1] in r".^$*+?{}[]\|()-":
                prefix.append(expression[index + 1])
                index += 2
                continue
            break
        if char == "^" and not prefix:
            index += 1
            continue
        if char in ".*+?{}[]()|$^":
            break
        prefix.append(char)
        index += 1

    literal = "".join(prefix)
    if len(literal) < 2:
        return None, case_insensitive
    return literal, case_insensitive


def _load_patterns() -> tuple[SecretPattern, ...]:
    catalog_path = files("secret_scanner").joinpath("patterns.json")
    catalog: dict[str, Any] = json.loads(catalog_path.read_text(encoding="utf-8"))
    loaded: list[SecretPattern] = []

    for item in catalog["patterns"]:
        if item.get("strategy") in {"identifier", "encoding"}:
            continue
        if item.get("id") in _NON_SECRET_PATTERN_IDS:
            continue
        try:
            raw_expression = item["regex"]
            expression = re.compile(raw_expression)
        except (KeyError, re.error) as error:
            pattern_id = item.get("id", "<unknown>")
            raise ValueError(f"Invalid regex in pattern {pattern_id}: {error}") from error
        required_prefix, prefix_case_insensitive = _literal_prefix(raw_expression)
        loaded.append(
            SecretPattern(
                name=item["name"],
                regex=expression,
                required_prefix=required_prefix,
                prefix_case_insensitive=prefix_case_insensitive,
            )
        )

    return tuple(loaded)


PATTERNS = _load_patterns()
