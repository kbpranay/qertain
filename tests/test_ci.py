# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
import io
import json
import zipfile

from qertain.ci import extract_baseline, sarif_payload, select_artifact, upsert_comment
from qertain.present import COMMENT_MARKER


class _Response:
    def __init__(self, payload):
        self.payload = payload

    def read(self):
        if isinstance(self.payload, bytes):
            return self.payload
        return json.dumps(self.payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_comment_is_updated_when_the_marker_already_exists():
    calls = []

    def opener(request):
        calls.append((request.method, request.full_url, request.data))
        if request.method == "GET":
            return _Response([{"id": 9, "body": COMMENT_MARKER + "\nold"}])
        return _Response({"id": 9})

    action = upsert_comment(opener, "https://api.example", "acme/qertain", 4, "token", COMMENT_MARKER + "\nnew")
    assert action == "updated"
    assert calls[1][0] == "PATCH"
    assert calls[1][1].endswith("/issues/comments/9")


def test_artifact_selection_and_zip():
    chosen = select_artifact(
        [
            {"name": "qertain-baseline", "expired": True, "created_at": "2026-12-06T00:00:00Z"},
            {"name": "qertain-baseline", "expired": False, "created_at": "2026-12-05T00:00:00Z", "id": 1},
            {"name": "qertain-baseline", "expired": False, "created_at": "2026-12-06T00:00:00Z", "id": 2},
        ],
        "qertain-baseline",
    )
    assert chosen["id"] == 2
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr("qertain-results.json", b'{"results": []}')
        bundle.writestr("nested/qertain-evidence.json", b'{"schema": "qertain.evidence.v1"}')
    name, content = extract_baseline(buffer.getvalue())
    assert name == "qertain-evidence.json"
    assert b"qertain.evidence.v1" in content


def test_sarif_payload_is_gzipped_base64():
    import base64
    import gzip

    body = sarif_payload(b'{"version":"2.1.0"}', "abc", "refs/heads/main")
    assert body["tool_name"] == "qertain"
    assert gzip.decompress(base64.b64decode(body["sarif"])) == b'{"version":"2.1.0"}'
