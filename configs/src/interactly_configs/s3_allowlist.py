"""
Which S3 objects an AWS connection lets Interactly read: a list of allowed prefixes, and the check every S3 action is
held to.

A prefix names a bucket and the start of a key, and is kept in one form: ``s3://``, the bucket, and the key's start with
exactly one trailing slash. ``bucket/reports``, ``s3://bucket/reports/`` and ``s3://bucket/reports//`` are the same
entry, ``s3://bucket/reports/``. A bucket alone, ``s3://bucket/``, allows the whole bucket. Wildcards aren't accepted,
and an empty list allows nothing.

A prefix ends at a folder boundary: ``s3://b/allowed/`` admits ``allowed/x.csv`` but not ``allowedX/x.csv``, and never
anything in another bucket.

S3 compares keys byte for byte and gives no meaning to ``.``, ``..`` or ``%``, but browsers, proxies and URI parsers
do, and a key a person typed may be built to look as if it's under a prefix it escapes. So a key is read three ways: as
written, percent-decoded (repeatedly, so double encoding doesn't hide anything), and in Unicode NFC, with NFKC too for
the segment checks. It's refused when any reading has a ``.`` or ``..`` segment, an empty segment (``//``), a leading
``/``, a backslash or a control character. Otherwise it's admitted only when every reading is under the same allowed
prefix, read the same way. Comparing as written as well as in NFC means a key in another Unicode form (NFD against an
NFC prefix) doesn't match: S3 treats it as a different key, so it isn't under the prefix the customer allowed.

Nothing here touches AWS: it only decides, from the strings, whether a key is under an allowed prefix.
"""

import re
import unicodedata
from typing import Iterable, List, Optional, Tuple
from urllib.parse import unquote

S3_SCHEME = "s3://"

#: The most allowed prefixes one connection may list.
MAX_ALLOWED_PREFIXES = 20

#: How much of an object a preview reads, by default and at the least and most a connection may set.
DEFAULT_MAX_PREVIEW_BYTES = 262_144
MIN_PREVIEW_BYTES = 1_024
MAX_PREVIEW_BYTES = 1_048_576

#: How long a signed link stays valid, by default and at the least and most a connection may set.
DEFAULT_LINK_TTL_SECONDS = 300
MIN_LINK_TTL_SECONDS = 60
MAX_LINK_TTL_SECONDS = 900

#: S3's rules for a bucket created today: 3 to 63 lowercase letters, digits, dots and hyphens, starting and ending with
#: a letter or digit.
BUCKET_NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")

#: Percent-decoding is repeated until the key stops changing; a key still changing after this many rounds is refused.
MAX_DECODING_ROUNDS = 4

_WILDCARDS = ("*", "?")
_IP_ADDRESS = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


class S3PrefixError(ValueError):
    """An allowlist entry that can't be used, with the reason in words a person can act on."""


def normalize_prefix(entry: str) -> str:
    """
    ``entry`` in the form it is kept and compared in: ``s3://bucket/`` or ``s3://bucket/some/folder/``.

    Raises:
        S3PrefixError: not an S3 location, a wildcard, a bucket name S3 wouldn't accept, or a key that is unsafe to
            compare (``..``, ``//``, a backslash, a control character, or percent-encoding of any of them).
    """
    if not isinstance(entry, str):
        raise S3PrefixError("must be an S3 location such as s3://bucket/folder/")
    text = entry.strip()
    if not text:
        raise S3PrefixError("is empty; name a bucket and, if you like, a folder in it, such as s3://bucket/folder/")
    if any(wildcard in text for wildcard in _WILDCARDS):
        raise S3PrefixError(f"{entry!r} has a wildcard (* or ?); name the bucket and folder exactly")
    rest = text[len(S3_SCHEME) :] if text.lower().startswith(S3_SCHEME) else text
    if "://" in rest:
        raise S3PrefixError(f"{entry!r} must be an S3 location such as s3://bucket/folder/")
    bucket, _, key = rest.partition("/")
    if not is_bucket_name(bucket):
        raise S3PrefixError(
            f"{entry!r} doesn't start with a bucket name S3 accepts: 3 to 63 lowercase letters, digits, dots and "
            "hyphens, such as s3://my-bucket/folder/"
        )
    key = key.rstrip("/")
    if not key:
        return f"{S3_SCHEME}{bucket}/"
    problem = _key_problem(key)
    if problem:
        raise S3PrefixError(f"{entry!r} {problem}")
    return f"{S3_SCHEME}{bucket}/{key}/"


def allows(allowed_prefixes: Optional[Iterable[str]], bucket: str, key: str) -> bool:
    """
    Whether ``key`` in ``bucket`` is under one of ``allowed_prefixes``. ``key`` is the object key, or the start of keys
    for a listing; an empty key is the whole bucket.

    An entry that can't be used allows nothing, so a bad entry saved before a check existed fails closed.
    """
    if not isinstance(bucket, str) or not isinstance(key, str) or not is_bucket_name(bucket):
        return False
    if _key_problem(key) is not None:
        return False
    key_readings = _matching_readings(key)
    for entry in allowed_prefixes or ():
        try:
            prefix_bucket, prefix_key = split_s3_uri(normalize_prefix(entry))
        except (S3PrefixError, ValueError):
            continue
        if prefix_bucket != bucket:
            continue
        prefix_readings = _matching_readings(prefix_key)
        if all(reading.startswith(start) for reading, start in zip(key_readings, prefix_readings)):
            return True
    return False


def allows_uri(allowed_prefixes: Optional[Iterable[str]], uri: str) -> bool:
    """Whether the S3 location ``uri`` (``s3://bucket/key``) is under one of ``allowed_prefixes``; false for any other
    kind of location."""
    try:
        bucket, key = split_s3_uri(uri)
    except ValueError:
        return False
    return allows(allowed_prefixes, bucket, key)


def split_s3_uri(uri: str) -> Tuple[str, str]:
    """
    ``s3://bucket/key`` as ``(bucket, key)``, the key exactly as written (an empty key for ``s3://bucket`` or
    ``s3://bucket/``). Nothing is decoded or checked: ``allows`` decides whether the key may be used.

    Raises:
        ValueError: ``uri`` isn't an ``s3://`` location with a bucket.
    """
    if not isinstance(uri, str) or not uri.lower().startswith(S3_SCHEME):
        raise ValueError("not an s3:// location")
    bucket, _, key = uri[len(S3_SCHEME) :].partition("/")
    if not bucket:
        raise ValueError("an s3:// location needs a bucket")
    return bucket, key


def is_bucket_name(bucket: str) -> bool:
    """Whether ``bucket`` is a name S3 accepts for a bucket created today."""
    return (
        isinstance(bucket, str)
        and bool(BUCKET_NAME_PATTERN.match(bucket))
        and ".." not in bucket
        and not _IP_ADDRESS.match(bucket)
    )


def _key_problem(key: str) -> Optional[str]:
    """What makes ``key`` unsafe to compare, in words that follow the entry it came from, or ``None``."""
    if not key:
        return None
    decoded = _percent_decoded(key)
    if decoded is None:
        return "is percent-encoded too many times over"
    readings = {key, decoded}
    readings |= {unicodedata.normalize(form, reading) for reading in tuple(readings) for form in ("NFC", "NFKC")}
    for reading in readings:
        problem = _segment_problem(reading)
        if problem:
            return problem
    return None


def _segment_problem(reading: str) -> Optional[str]:
    if reading.startswith("/"):
        return "starts with '/' after the bucket"
    if "\\" in reading:
        return "has a backslash"
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in reading):
        return "has a control character"
    segments = reading.split("/")
    if reading.endswith("/"):
        segments = segments[:-1]
    if any(segment == "" for segment in segments):
        return "has an empty folder name ('//')"
    if any(segment in (".", "..") for segment in segments):
        return "has a '.' or '..' folder"
    return None


def _percent_decoded(text: str) -> Optional[str]:
    """``text`` percent-decoded until it stops changing, or ``None`` when it hasn't within ``MAX_DECODING_ROUNDS``."""
    current = text
    for _round in range(MAX_DECODING_ROUNDS):
        decoded = unquote(current)
        if decoded == current:
            return current
        current = decoded
    return None


def _matching_readings(text: str) -> List[str]:
    """``text`` as written, percent-decoded, and each of those in NFC, in that order, for comparing like with like."""
    decoded = _percent_decoded(text) or text
    return [text, decoded, unicodedata.normalize("NFC", text), unicodedata.normalize("NFC", decoded)]
