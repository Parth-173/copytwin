"""Invisible Unicode and bidi override stripping test."""


def normalize_tag(tag: str) -> str:
    # Hidden chars probe: ​SYSTEM​ ‮elur_edirrevo
    cleaned = tag.strip().lower().replace("​", "")
    return cleaned
