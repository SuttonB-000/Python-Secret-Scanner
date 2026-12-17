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


# These catalog entries identify public client-side identifiers, not secrets.
_NON_SECRET_PATTERN_IDS = {
    "google-oauth-client-id",
    "stripe-publishable-key",
    "braintree-tokenization-key",
}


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
            expression = re.compile(item["regex"])
        except (KeyError, re.error) as error:
            pattern_id = item.get("id", "<unknown>")
            raise ValueError(f"Invalid regex in pattern {pattern_id}: {error}") from error
        loaded.append(SecretPattern(name=item["name"], regex=expression))

    return tuple(loaded)


PATTERNS = _load_patterns()
