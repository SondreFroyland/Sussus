"""Where a program says which version it is, and how to read it.

A row in ``products.py`` holds at most a few of these. One without a path is read
from the pages that were fetched to recognise the program; one with a path costs a
request, which is sent only once the program is recognised. Only the version leaves
this module: the answer it was read from can hold secrets (Sonarr's holds its API key).
"""

from __future__ import annotations

import re
from base64 import b64decode
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, NamedTuple

from sussus.recognition.library import Answer, Page

# Digits and dots, and what ``matching.versions`` can order after them: a pre-release tag,
# or "+security-01", Grafana's build with the fixes. What else follows ("-62960",
# "-fa660d0cd") is a build and is left out.
# "[0-9]", because "\d" also takes the digits of other scripts.
_TAG: Final = r"(?:-(?:alpha|beta|rc)[.-]?[0-9]{0,3}|\+security-[0-9]{1,3})?"
NUMBER: Final = r"v?([0-9]{1,6}(?:\.[0-9]{1,6}){1,4}" + _TAG + r")(?![\w.])"
_SANE: Final = re.compile(r"[0-9]{1,6}(?:\.[0-9]{1,6}){1,4}" + _TAG)


@dataclass(frozen=True, slots=True)
class Version:
    # What the version is found by ("^" and "$" are of a line; no "*" or "+", which can be
    # slow on a page written for it). One group is the version; several are its numbers,
    # written without dots ("10601" is 1.6.1).
    pattern: str
    path: str = ""  # a fixed path; "": the pages the program was recognised by
    part: str = "body"  # as in ``library.py``
    # What the answer must also hold to be this program's. Without it, the answer from
    # ``path`` must have status 200.
    shows: str = ""
    cpe: str = ""  # when this version is of another product in NVD than the row's
    # Not the program's version, but that of a part of it with its own (and its ``cpe``):
    # this is the name of the part. Read from an answer that was asked for anyway.
    part_name: str = ""
    # The version is inside Base64 text: this finds that text, ``pattern`` is for what it says.
    encoded: str = ""
    # (pattern, edition as in NVD's sw_edition): the first that is found in ``part``.
    editions: tuple[tuple[str, str], ...] = ()


class Reading(NamedTuple):
    version: str
    edition: str  # "": not told


def read(version: Version, answers: Sequence[Answer]) -> Reading | None:
    """What one of the answers says of the program's version."""
    for answer in answers:
        page = Page(answer)
        if version.shows not in page.part("response"):
            continue
        if version.path and not version.shows and answer.status != 200:
            continue
        text = page.part(version.part)
        if version.encoded:
            text = _decoded(re.search(version.encoded, text, re.M))
        found = re.search(version.pattern, text, re.M)
        if found is None:
            continue
        groups = [group for group in found.groups() if group]
        number = groups[0] if len(groups) == 1 else ".".join(str(int(g)) for g in groups)
        if _SANE.fullmatch(number):
            said = (e for p, e in version.editions if re.search(p, page.part(version.part), re.M))
            return Reading(number, next(said, ""))
    return None


def _decoded(found: re.Match[str] | None) -> str:
    try:
        return b64decode(found[1], validate=True).decode("utf-8", "replace") if found else ""
    except ValueError:
        return ""
