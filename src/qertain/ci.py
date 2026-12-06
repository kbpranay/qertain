# Copyright 2026 Qertain
# SPDX-License-Identifier: Apache-2.0
"""GitHub Actions helpers: PR comment, baseline artifact, SARIF upload.

These talk to GitHub only when the workflow asks them to. They are not telemetry.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import io
import json
import os
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from qertain.present import COMMENT_MARKER

PREFERRED = ("qertain-evidence.json", "qertain-results.json")


class GitHubError(Exception):
    pass


def _request(opener, url: str, token: str, method: str = "GET", body: bytes | None = None):
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "qertain-action",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener(request) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise GitHubError(f"{method} {url} failed: HTTP {exc.code} {detail}") from exc
    except urllib.error.URLError as exc:
        raise GitHubError(f"{method} {url} failed: {exc}") from exc
    if not raw:
        return {}
    return json.loads(raw.decode("utf-8"))


def list_comments(opener, api: str, repo: str, pr: int, token: str) -> list[dict]:
    url = f"{api}/repos/{repo}/issues/{pr}/comments?per_page=100"
    payload = _request(opener, url, token)
    return payload if isinstance(payload, list) else []


def upsert_comment(opener, api: str, repo: str, pr: int, token: str, body: str) -> str:
    existing = None
    for comment in list_comments(opener, api, repo, pr, token):
        if COMMENT_MARKER in str(comment.get("body") or ""):
            existing = comment
            break
    encoded = json.dumps({"body": body}).encode("utf-8")
    if existing is not None:
        url = f"{api}/repos/{repo}/issues/comments/{existing['id']}"
        _request(opener, url, token, method="PATCH", body=encoded)
        return "updated"
    url = f"{api}/repos/{repo}/issues/{pr}/comments"
    _request(opener, url, token, method="POST", body=encoded)
    return "created"


def select_artifact(artifacts: list[dict], name: str) -> dict | None:
    matches = [item for item in artifacts if item.get("name") == name and not item.get("expired")]
    if not matches:
        return None
    matches.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    return matches[0]


def extract_baseline(archive: bytes) -> tuple[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        names = bundle.namelist()
        chosen = None
        for preferred in PREFERRED:
            for name in names:
                if Path(name).name == preferred:
                    chosen = name
                    break
            if chosen:
                break
        if chosen is None:
            json_names = [name for name in names if name.endswith(".json")]
            if len(json_names) == 1:
                chosen = json_names[0]
        if chosen is None:
            raise GitHubError("baseline artifact did not contain qertain JSON")
        return Path(chosen).name, bundle.read(chosen)


def sarif_payload(sarif: bytes, commit: str, ref: str) -> dict:
    return {
        "commit_sha": commit,
        "ref": ref,
        "sarif": base64.b64encode(gzip.compress(sarif)).decode("ascii"),
        "tool_name": "qertain",
    }


def write_step_outputs(report_path: str, code: int) -> int:
    """Append action outputs. The scan's exit code is preserved."""
    destination = os.environ.get("GITHUB_OUTPUT")
    data = json.loads(Path(report_path).read_text(encoding="utf-8"))
    counts = data.get("counts") or {}
    lines = [
        f"hybrid={counts.get('hybrid', 0)}",
        f"classical={counts.get('classical', 0)}",
        f"unreachable={counts.get('unreachable', 0)}",
        f"regressions={len(data.get('regressions') or [])}",
        f"results-json={report_path}",
        f"evidence={Path(report_path).with_name('qertain-evidence.json')}",
        f"sarif={Path(report_path).with_name('qertain.sarif')}",
        f"badge-json={Path(report_path).with_name('qertain-badge.json')}",
        f"badge-svg={Path(report_path).with_name('qertain-badge.svg')}",
        f"exit-code={code}",
    ]
    text = "\n".join(lines) + "\n"
    if destination:
        with open(destination, "a", encoding="utf-8") as handle:
            handle.write(text)
    else:
        sys.stdout.write(text)
    return 0


def pull_request_number() -> int | None:
    event = os.environ.get("GITHUB_EVENT_NAME")
    if event != "pull_request":
        return None
    path = os.environ.get("GITHUB_EVENT_PATH")
    if path and Path(path).is_file():
        try:
            payload = json.loads(Path(path).read_text(encoding="utf-8"))
            number = payload.get("pull_request", {}).get("number") or payload.get("number")
            if number:
                return int(number)
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            pass
    ref = os.environ.get("GITHUB_REF") or ""
    parts = ref.split("/")
    if len(parts) >= 3 and parts[1] == "pull" and parts[2].isdigit():
        return int(parts[2])
    return None


def _opener():
    return urllib.request.urlopen


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="qertain.ci")
    sub = parser.add_subparsers(dest="command", required=True)
    comment = sub.add_parser("comment")
    comment.add_argument("--file", required=True)
    artifact = sub.add_parser("fetch-artifact")
    artifact.add_argument("--name", required=True)
    artifact.add_argument("--dest", required=True)
    upload = sub.add_parser("upload-sarif")
    upload.add_argument("--file", required=True)
    outputs = sub.add_parser("outputs")
    outputs.add_argument("--report", required=True)
    outputs.add_argument("--code", type=int, required=True)
    args = parser.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN") or ""
    repo = os.environ.get("GITHUB_REPOSITORY") or ""
    api = os.environ.get("GITHUB_API_URL") or "https://api.github.com"
    try:
        if args.command == "outputs":
            return write_step_outputs(args.report, args.code)
        if args.command == "comment":
            number = pull_request_number()
            if number is None:
                print("qertain: not a pull request; skipping the comment", file=sys.stderr)
                return 0
            if not token or not repo:
                print("qertain: GITHUB_TOKEN or GITHUB_REPOSITORY is unset; skipping the comment", file=sys.stderr)
                return 0
            body = Path(args.file).read_text(encoding="utf-8")
            action = upsert_comment(_opener(), api.rstrip("/"), repo, number, token, body)
            print(f"qertain: {action} pull request comment on #{number}")
            return 0
        if args.command == "fetch-artifact":
            if not token or not repo:
                print("qertain: no GitHub token; baseline artifact not downloaded", file=sys.stderr)
                return 0
            url = f"{api.rstrip('/')}/repos/{repo}/actions/artifacts?name={args.name}&per_page=100"
            payload = _request(_opener(), url, token)
            chosen = select_artifact(payload.get("artifacts") or [], args.name)
            if chosen is None:
                print(f"qertain: no artifact named {args.name}", file=sys.stderr)
                return 0
            download = chosen.get("archive_download_url")
            request = urllib.request.Request(
                download,
                headers={
                    "Authorization": f"Bearer {token}",
                    "User-Agent": "qertain-action",
                    "Accept": "application/vnd.github+json",
                },
            )
            with _opener()(request) as response:
                archive = response.read()
            filename, content = extract_baseline(archive)
            Path(args.dest).write_bytes(content)
            print(f"qertain: wrote {args.dest} from artifact {args.name} ({filename})")
            return 0
        if args.command == "upload-sarif":
            if not token or not repo:
                raise GitHubError("sarif upload needs GITHUB_TOKEN and GITHUB_REPOSITORY")
            commit = os.environ.get("GITHUB_SHA") or ""
            ref = os.environ.get("GITHUB_REF") or ""
            if not commit or not ref:
                raise GitHubError("sarif upload needs GITHUB_SHA and GITHUB_REF")
            body = sarif_payload(Path(args.file).read_bytes(), commit, ref)
            url = f"{api.rstrip('/')}/repos/{repo}/code-scanning/sarifs"
            _request(_opener(), url, token, method="POST", body=json.dumps(body).encode("utf-8"))
            print("qertain: uploaded SARIF")
            return 0
    except GitHubError as exc:
        print(f"qertain: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
