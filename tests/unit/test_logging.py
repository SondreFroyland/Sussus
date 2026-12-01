"""Secret redaction in log events."""

from __future__ import annotations

import json

from sussus.logging import REDACTED, collect_secrets, redact


class TestRedaction:
    def test_collects_only_sussus_credentials(self) -> None:
        env = {
            "SUSSUS_NVD_API_KEY": "abcdef-123456",
            "SUSSUS_LANG": "nb-NO-long-value",
            "OTHER_TOKEN": "zzzzzzzzzz",
            "SUSSUS_TOKEN": "x",
        }
        assert collect_secrets(env) == frozenset({"abcdef-123456"})

    def test_values_and_secret_named_fields_are_scrubbed(self) -> None:
        secrets = frozenset({"abcdef-123456"})
        event = {
            "event": "GET https://api.test/?apiKey=abcdef-123456",
            "headers": {"apiKey": "abcdef-123456", "Accept": "*/*"},
            "password": "hunter2",
            "nested": [{"note": "key is abcdef-123456"}],
            "count": 3,
        }
        cleaned = redact(event, secrets)
        assert "abcdef-123456" not in json.dumps(cleaned)
        assert "hunter2" not in json.dumps(cleaned)
        assert cleaned["headers"]["apiKey"] == REDACTED
        assert cleaned["headers"]["Accept"] == "*/*"
        assert cleaned["count"] == 3
