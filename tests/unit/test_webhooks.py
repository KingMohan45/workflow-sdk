"""
Unit tests for webhook signature verification.
"""

from __future__ import annotations

import hashlib
import hmac
import time

import pytest

from interactly.webhooks import WebhookVerificationError, verify_signature


def _sign(payload: bytes, secret: str) -> str:
    return hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


def _sign_with_timestamp(payload: bytes, secret: str, timestamp: str) -> str:
    return hmac.new(secret.encode(), timestamp.encode("utf-8") + b"." + payload, hashlib.sha256).hexdigest()


class TestVerifySignature:
    def test_valid_signature_passes(self):
        # Arrange
        payload = b'{"event": "workflow.completed"}'
        secret = "my-webhook-secret"
        signature = _sign(payload, secret)

        # Act / Assert — should not raise
        verify_signature(payload, secret, signature)

    def test_invalid_signature_raises(self):
        payload = b'{"event": "workflow.completed"}'
        with pytest.raises(WebhookVerificationError, match="Signature mismatch"):
            verify_signature(payload, "my-secret", "bad-signature")

    def test_missing_signature_raises(self):
        with pytest.raises(WebhookVerificationError, match="Missing"):
            verify_signature(b"payload", "secret", None)

    def test_empty_signature_raises(self):
        with pytest.raises(WebhookVerificationError):
            verify_signature(b"payload", "secret", "")

    def test_tampered_payload_fails(self):
        # Arrange — sign original, but verify against tampered payload.
        original = b'{"event": "workflow.completed"}'
        tampered = b'{"event": "workflow.failed"}'
        secret = "my-secret"
        signature = _sign(original, secret)

        with pytest.raises(WebhookVerificationError):
            verify_signature(tampered, secret, signature)

    def test_timestamp_too_old_raises(self):
        payload = b'{"event": "test"}'
        secret = "my-secret"
        signature = _sign(payload, secret)
        old_ts = str(int(time.time()) - 400)  # 400 seconds ago.

        with pytest.raises(WebhookVerificationError, match="too old"):
            verify_signature(payload, secret, signature, max_age_seconds=300, timestamp_header=old_ts)

    def test_fresh_timestamp_passes(self):
        payload = b'{"event": "test"}'
        secret = "my-secret"
        signature = _sign(payload, secret)
        ts = str(int(time.time()))

        # Should not raise.
        verify_signature(payload, secret, signature, max_age_seconds=300, timestamp_header=ts)

    def test_invalid_timestamp_header_raises(self):
        payload = b'{"event": "test"}'
        secret = "my-secret"
        signature = _sign(payload, secret)

        with pytest.raises(WebhookVerificationError, match="Invalid timestamp"):
            verify_signature(payload, secret, signature, timestamp_header="not-a-number")

    def test_legacy_mode_preserves_future_timestamp_behavior(self, monkeypatch):
        now = 1_700_000_000
        monkeypatch.setattr("interactly.webhooks.time.time", lambda: float(now))
        payload = b'{"event": "test"}'
        secret = "my-secret"
        signature = _sign(payload, secret)

        # Default include_timestamp=False stays backwards-compatible with payload-only callers.
        verify_signature(payload, secret, signature, max_age_seconds=300, timestamp_header=str(now + 400))

    def test_include_timestamp_valid_and_boundary_timestamps_pass(self, monkeypatch):
        now = 1_700_000_000
        monkeypatch.setattr("interactly.webhooks.time.time", lambda: float(now))
        payload = b'{"event": "test"}'
        secret = "my-secret"

        for ts in (str(now), str(now - 300), str(now + 300)):
            signature = _sign_with_timestamp(payload, secret, ts)
            verify_signature(
                payload,
                secret,
                signature,
                max_age_seconds=300,
                timestamp_header=ts,
                include_timestamp=True,
            )

    def test_include_timestamp_stale_timestamp_raises(self, monkeypatch):
        now = 1_700_000_000
        monkeypatch.setattr("interactly.webhooks.time.time", lambda: float(now))
        payload = b'{"event": "test"}'
        secret = "my-secret"
        stale_ts = str(now - 301)
        signature = _sign_with_timestamp(payload, secret, stale_ts)

        with pytest.raises(WebhookVerificationError, match="too old"):
            verify_signature(
                payload,
                secret,
                signature,
                max_age_seconds=300,
                timestamp_header=stale_ts,
                include_timestamp=True,
            )

    def test_include_timestamp_future_timestamp_raises(self, monkeypatch):
        now = 1_700_000_000
        monkeypatch.setattr("interactly.webhooks.time.time", lambda: float(now))
        payload = b'{"event": "test"}'
        secret = "my-secret"
        future_ts = str(now + 301)
        signature = _sign_with_timestamp(payload, secret, future_ts)

        with pytest.raises(WebhookVerificationError, match="future"):
            verify_signature(
                payload,
                secret,
                signature,
                max_age_seconds=300,
                timestamp_header=future_ts,
                include_timestamp=True,
            )

    def test_include_timestamp_missing_header_raises(self):
        payload = b'{"event": "test"}'
        secret = "my-secret"
        signature = _sign(payload, secret)

        with pytest.raises(WebhookVerificationError, match="Missing X-Interactly-Timestamp"):
            verify_signature(payload, secret, signature, include_timestamp=True)

    def test_include_timestamp_rejects_swapped_timestamp_replay(self, monkeypatch):
        now = 1_700_000_000
        monkeypatch.setattr("interactly.webhooks.time.time", lambda: float(now))
        payload = b'{"event": "test"}'
        secret = "my-secret"
        old_ts = str(now - 400)
        fresh_ts = str(now)
        signature = _sign_with_timestamp(payload, secret, old_ts)

        with pytest.raises(WebhookVerificationError, match="Signature mismatch"):
            verify_signature(
                payload,
                secret,
                signature,
                max_age_seconds=300,
                timestamp_header=fresh_ts,
                include_timestamp=True,
            )

    def test_include_timestamp_rejects_payload_only_signature(self, monkeypatch):
        now = 1_700_000_000
        monkeypatch.setattr("interactly.webhooks.time.time", lambda: float(now))
        payload = b'{"event": "test"}'
        secret = "my-secret"
        ts = str(now)
        signature = _sign(payload, secret)

        with pytest.raises(WebhookVerificationError, match="Signature mismatch"):
            verify_signature(
                payload,
                secret,
                signature,
                max_age_seconds=300,
                timestamp_header=ts,
                include_timestamp=True,
            )
