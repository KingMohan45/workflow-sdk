"""
Webhook signature verification helper.

When you configure a webhook endpoint in the Interactly dashboard, the server
signs every outgoing request with HMAC-SHA256 using your webhook secret.  Use
``verify_signature()`` to confirm that a received payload came from Interactly.

Usage::

    from interactly.webhooks import verify_signature, WebhookVerificationError

    @app.post("/webhook")
    async def handle_webhook(request: Request):
        payload = await request.body()
        try:
            verify_signature(
                payload=payload,
                secret=settings.INTERACTLY_WEBHOOK_SECRET,
                signature_header=request.headers.get("X-Interactly-Signature"),
            )
        except WebhookVerificationError:
            raise HTTPException(status_code=400, detail="Invalid signature")

        event = json.loads(payload)
        ...
"""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Optional

__all__ = ["WebhookVerificationError", "verify_signature"]


class WebhookVerificationError(Exception):
    """Raised when a webhook payload signature cannot be verified."""


def verify_signature(
    payload: bytes,
    secret: str,
    signature_header: Optional[str],
    *,
    max_age_seconds: int = 300,
    timestamp_header: Optional[str] = None,
    include_timestamp: bool = False,
) -> None:
    """
    Verify a webhook payload using HMAC-SHA256.

    By default the server computes ``HMAC-SHA256(secret, payload)`` and sends
    the hex digest in the ``X-Interactly-Signature`` header.

    Set ``include_timestamp=True`` for senders that sign
    ``f"{timestamp}.{payload}"`` so a captured valid payload cannot be replayed
    with a forged fresh ``X-Interactly-Timestamp`` header (requires matching
    server-side signing). This mode also enforces a symmetric future-skew bound.
    Default ``include_timestamp=False`` preserves existing payload-only behavior.

    Args:
        payload:           The raw request body bytes.
        secret:            Your webhook signing secret from the dashboard.
        signature_header:  Value of the ``X-Interactly-Signature`` header.
        max_age_seconds:   Reject payloads older than this (and newer than this
                           when ``include_timestamp=True``). Only applied when
                           ``timestamp_header`` is provided.
        timestamp_header:  Value of the ``X-Interactly-Timestamp`` header (Unix seconds).
        include_timestamp: When ``True``, require ``timestamp_header``, verify
                           ``HMAC-SHA256(secret, f"{timestamp}." + payload)``,
                           and reject future-skewed timestamps beyond ``max_age_seconds``.

    Raises:
        WebhookVerificationError: If the signature or required timestamp is
                                  absent, malformed, or does not match, or if
                                  the timestamp is outside ``max_age_seconds``.
    """
    if not signature_header:
        raise WebhookVerificationError("Missing X-Interactly-Signature header")

    ts: Optional[int] = None
    signed_payload = payload
    if include_timestamp:
        if timestamp_header is None or not timestamp_header.strip():
            raise WebhookVerificationError("Missing X-Interactly-Timestamp header")
        ts_raw = timestamp_header.strip()
        try:
            ts = int(ts_raw)
        except ValueError:
            raise WebhookVerificationError(f"Invalid timestamp header value: {timestamp_header!r}")
        signed_payload = ts_raw.encode("utf-8") + b"." + payload

    expected = hmac.new(
        secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()

    # Use a constant-time comparison to prevent timing attacks.
    if not hmac.compare_digest(expected, signature_header.strip()):
        raise WebhookVerificationError("Signature mismatch — payload may be tampered with")

    # Optional replay-protection check.
    if timestamp_header is not None:
        if ts is None:
            try:
                ts = int(timestamp_header)
            except ValueError:
                raise WebhookVerificationError(f"Invalid timestamp header value: {timestamp_header!r}")
        age = int(time.time()) - ts
        if age > max_age_seconds:
            raise WebhookVerificationError(
                f"Webhook payload is too old ({age}s > {max_age_seconds}s limit)"
            )
        if include_timestamp and age < -max_age_seconds:
            raise WebhookVerificationError(
                f"Webhook timestamp is too far in the future ({-age}s > {max_age_seconds}s limit)"
            )
