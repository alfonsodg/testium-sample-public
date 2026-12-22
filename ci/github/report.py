#!/usr/bin/env python3
"""Job summary and annotations of a testium run inside a GitHub Actions job.

The script reads the SARIF report the analysis wrote, annotates the findings
that sit on the lines the change touches and writes the result of the quality
gate to the job summary. It uses the standard library only, so any runner
with `python3` can run it.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from typing import Any

# Key of the stable fingerprint testium writes in `partialFingerprints`.
FINGERPRINT_KEY = "testiumFingerprint/v1"

# SARIF level of a result, as the annotation level of a workflow command.
ANNOTATION_LEVELS = {"error": "error", "warning": "warning", "note": "notice"}

# Severities of testium, in the order the summary lists them.
SEVERITIES = ("blocker", "critical", "major", "minor", "info")

# Largest number of lines of the run the summary quotes.
LOG_LINES = 40

_ESCAPE = re.compile(r"%([0-9A-Fa-f]{2})")
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def unquote(text: str) -> str:
    """Percent-decoded text, read as a path."""
    raw = bytearray()
    position = 0
    for match in _ESCAPE.finditer(text):
        raw.extend(text[position : match.start()].encode("utf-8"))
        raw.append(int(match.group(1), 16))
        position = match.end()
    raw.extend(text[position:].encode("utf-8"))
    return raw.decode("utf-8", errors="replace")


def escape_data(text: str) -> str:
    """Text of a workflow command."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(text: str) -> str:
    """Property of a workflow command."""
    return escape_data(text).replace(":", "%3A").replace(",", "%2C")


def git(repository: str, arguments: list[str]) -> tuple[int, str]:
    """Run git inside `repository` and answer with its status and output."""
    completed = subprocess.run(
        ["git", "-C", repository, *arguments],
        capture_output=True,
        text=True,
        check=False,
    )
    return completed.returncode, completed.stdout


def resolve_base(repository: str, base: str) -> str | None:
    """Commit the change forked from, or `None` when no base can be read."""
    candidates = [base, f"origin/{base}"]
    for candidate in candidates:
        status, output = git(repository, ["merge-base", candidate, "HEAD"])
        if status == 0 and output.strip():
            return output.strip()
    # A shallow or partial checkout does not hold the base: fetch it once.
    git(repository, ["fetch", "--no-tags", "--quiet", "origin", base])
    git(
        repository,
        [
            "fetch",
            "--no-tags",
            "--quiet",
            "origin",
            f"+refs/heads/{base}:refs/remotes/origin/{base}",
        ],
    )
    for candidate in [*candidates, "FETCH_HEAD"]:
        status, output = git(repository, ["merge-base", candidate, "HEAD"])
        if status == 0 and output.strip():
            return output.strip()
    return None


def parse_new_path(text: str) -> str | None:
    """Path of the new side of a diff header, or `None` for a deletion."""
    if text == "/dev/null":
        return None
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        text = unquote(text[1:-1])
    return text.removeprefix("b/") or None


def changed_lines(repository: str, base: str) -> tuple[dict[str, set[int]], str]:
    """Lines the change adds, by path relative to the top of the repository.

    The second value says what happened, so the summary can explain why no
    annotation was written.
    """
    status, top = git(repository, ["rev-parse", "--show-toplevel"])
    if status != 0 or not top.strip():
        return {}, "the analysed path is not a git repository"
    merge_base = resolve_base(repository, base)
    if merge_base is None:
        return {}, f"no merge base between `{base}` and the analysed revision"
    status, diff = git(
        repository,
        [
            "-c",
            "core.quotepath=false",
            "diff",
            "--unified=0",
            "--no-color",
            "--no-renames",
            merge_base,
            "HEAD",
        ],
    )
    if status != 0:
        return {}, f"the diff against `{merge_base[:12]}` could not be read"
    lines: dict[str, set[int]] = {}
    current: str | None = None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            current = parse_new_path(line[4:])
        elif current is not None and line.startswith("@@"):
            match = _HUNK.match(line)
            if match is None:
                continue
            start = int(match.group(1))
            count = int(match.group(2) or 1)
            if count > 0:
                lines.setdefault(current, set()).update(range(start, start + count))
    return lines, f"the merge base with `{base}` is `{merge_base[:12]}`"


def load_sarif(path: str) -> dict[str, Any]:
    """The SARIF document at `path`."""
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    if not isinstance(document, dict):
        raise TypeError("the report is not a SARIF document")
    return document


def findings_of(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Every result of the report, with the fields the annotations need."""
    findings: list[dict[str, Any]] = []
    for run in document.get("runs", []) or []:
        for result in run.get("results", []) or []:
            locations = result.get("locations") or []
            physical = {}
            if locations:
                physical = locations[0].get("physicalLocation", {}) or {}
            artifact = physical.get("artifactLocation", {}) or {}
            region = physical.get("region", {}) or {}
            properties = result.get("properties", {}) or {}
            message = result.get("message", {}) or {}
            findings.append(
                {
                    "rule": result.get("ruleId", "") or "",
                    "level": result.get("level", "warning") or "warning",
                    "severity": properties.get("severity", "") or "",
                    "message": message.get("text", "") or "",
                    "uri": artifact.get("uri", "") or "",
                    "start_line": int(region.get("startLine", 0) or 0),
                    "end_line": int(region.get("endLine", 0) or 0),
                    "start_column": int(region.get("startColumn", 0) or 0),
                    "end_column": int(region.get("endColumn", 0) or 0),
                    "fingerprint": (result.get("partialFingerprints", {}) or {}).get(
                        FINGERPRINT_KEY, ""
                    ),
                }
            )
    return findings


def annotation_command(finding: dict[str, Any], path: str) -> str:
    """Workflow command that annotates one finding."""
    level = ANNOTATION_LEVELS.get(finding["level"], "warning")
    title = finding["rule"] or "testium"
    if finding["severity"]:
        title = f"{title} ({finding['severity']})"
    properties = [f"file={escape_property(path)}", f"line={finding['start_line']}"]
    if finding["end_line"] > finding["start_line"]:
        properties.append(f"endLine={finding['end_line']}")
        if finding["start_column"] > 0:
            properties.append(f"col={finding['start_column']}")
        if finding["end_column"] > 0:
            properties.append(f"endColumn={finding['end_column']}")
    elif (
        finding["start_column"] > 0 and finding["end_column"] > finding["start_column"]
    ):
        properties.append(f"col={finding['start_column']}")
        properties.append(f"endColumn={finding['end_column']}")
    properties.append(f"title={escape_property(title)}")
    return f"::{level} {','.join(properties)}::{escape_data(finding['message'])}"


def relative_to(path: str, root: str) -> str:
    """`path` as the runner writes it: relative to `root`, with `/`."""
    try:
        relative = os.path.relpath(path, root)
    except ValueError:
        return path.replace(os.sep, "/")
    return relative.replace(os.sep, "/")


def gate_state(exit_code: str) -> str:
    """What the exit code of the analysis says about the gate."""
    if exit_code == "0":
        return "passed"
    if exit_code == "1":
        return "failed"
    if exit_code == "2":
        return "not evaluated: the run could not finish"
    if exit_code == "":
        return "not evaluated: the analysis did not run"
    return f"not evaluated: the analysis ended with exit code {exit_code}"


def log_lines(path: str | None) -> list[str]:
    """Lines of the run the summary quotes."""
    if not path or not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as handle:
        lines = handle.read().splitlines()
    return lines[:LOG_LINES]


def summary(
    exit_code: str,
    sarif_path: str,
    report_loaded: bool,
    findings: list[dict[str, Any]],
    on_changed: int,
    annotations: int,
    suppressed: int,
    changed_note: str,
    version: str,
    lines: list[str],
) -> str:
    """The markdown of the job summary."""
    rows = [
        ("Quality gate", gate_state(exit_code)),
        ("Exit code", exit_code or "none"),
        ("Findings", str(len(findings)) if report_loaded else "no report"),
        ("Findings on the changed lines", str(on_changed)),
        (
            "Annotations written",
            str(annotations)
            if not suppressed
            else f"{annotations} ({suppressed} left out)",
        ),
        ("Changed lines", changed_note),
        ("testium", version or "unknown"),
        ("Report", f"`{sarif_path}`"),
    ]
    body = ["## testium", "", "| What | Value |", "|---|---|"]
    body.extend(f"| {name} | {value} |" for name, value in rows)

    if report_loaded:
        counts = {severity: 0 for severity in SEVERITIES}
        for finding in findings:
            severity = finding["severity"] or finding["level"]
            counts[severity] = counts.get(severity, 0) + 1
        body.extend(
            ["", "### Findings by severity", "", "| Severity | Findings |", "|---|---|"]
        )
        body.extend(f"| {severity} | {counts[severity]} |" for severity in counts)
        if not findings:
            body.extend(["", "The analysis found nothing."])

    if lines:
        body.extend(["", "### The run", "", "```text", *lines, "```"])
    return "\n".join(body) + "\n"


def parse_arguments(argv: list[str]) -> argparse.Namespace:
    """Options of the script."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sarif", required=True, help="SARIF report of the run")
    parser.add_argument("--repo", default=".", help="repository the analysis read")
    parser.add_argument("--workspace", default=".", help="workspace of the job")
    parser.add_argument("--base", default="", help="ref the changed lines come from")
    parser.add_argument(
        "--scope",
        choices=("changed", "all"),
        default="changed",
        help="which findings are annotated",
    )
    parser.add_argument(
        "--max-annotations",
        type=int,
        default=50,
        help="largest number of annotations to write",
    )
    parser.add_argument("--annotate", action="store_true", help="write annotations")
    parser.add_argument("--exit-code", default="", help="exit code of the analysis")
    parser.add_argument("--stderr-file", default="", help="log of the run")
    parser.add_argument("--summary-file", default="", help="job summary to append to")
    parser.add_argument("--outputs-file", default="", help="outputs of the step")
    return parser.parse_args(argv)


def write_outputs(path: str, values: dict[str, int]) -> None:
    """Outputs of the step, in the `key=value` shape the runner reads."""
    if not path:
        return
    with open(path, "w", encoding="utf-8") as handle:
        handle.writelines(f"{key}={value}\n" for key, value in values.items())


def main(argv: list[str]) -> int:
    """Write the annotations, the job summary and the outputs of the step."""
    arguments = parse_arguments(argv)
    workspace = os.path.realpath(arguments.workspace)
    repository = os.path.realpath(arguments.repo)

    document: dict[str, Any] = {}
    report_loaded = False
    findings: list[dict[str, Any]] = []
    version = ""
    if os.path.isfile(arguments.sarif):
        try:
            document = load_sarif(arguments.sarif)
        except (OSError, TypeError, ValueError, json.JSONDecodeError) as error:
            print(f"::error::testium: the SARIF report could not be read: {error}")
            return 1
        report_loaded = True
        findings = findings_of(document)
        runs = document.get("runs", []) or []
        if runs:
            driver = (runs[0].get("tool", {}) or {}).get("driver", {}) or {}
            version = str(driver.get("version", "") or "")
    else:
        print(
            "::warning::testium: the analysis wrote no SARIF report; "
            "there is nothing to annotate"
        )

    lines: dict[str, set[int]] = {}
    changed_note = "not computed: no base ref was resolved"
    if arguments.scope == "changed" and arguments.base:
        lines, changed_note = changed_lines(repository, arguments.base)
    elif arguments.scope == "all":
        changed_note = "every finding is annotated"

    prefix = ""
    status, top = git(repository, ["rev-parse", "--show-toplevel"])
    if status == 0 and top.strip():
        prefix = relative_to(repository, os.path.realpath(top.strip()))
        if prefix == ".":
            prefix = ""

    on_changed = 0
    commands: list[str] = []
    for finding in findings:
        if not finding["uri"] or finding["start_line"] <= 0:
            continue
        path = unquote(finding["uri"])
        top_path = f"{prefix}/{path}" if prefix else path
        touched = False
        if arguments.scope == "all":
            touched = True
        else:
            changed = lines.get(top_path, set())
            end = max(finding["end_line"], finding["start_line"])
            touched = any(
                line in changed for line in range(finding["start_line"], end + 1)
            )
        if not touched:
            continue
        on_changed += 1
        if arguments.annotate:
            file_path = relative_to(os.path.join(repository, path), workspace)
            commands.append(annotation_command(finding, file_path))

    commands.sort()
    written = commands[: max(arguments.max_annotations, 0)]
    suppressed = len(commands) - len(written)
    for command in written:
        print(command)
    if suppressed:
        print(
            f"::notice::testium: {suppressed} annotations were left out; "
            "raise the input 'max-annotations' to write them"
        )

    if arguments.annotate and arguments.scope == "changed" and not lines:
        print(f"::notice::testium: no changed line was computed: {changed_note}")

    if arguments.summary_file:
        text = summary(
            arguments.exit_code,
            arguments.sarif,
            report_loaded,
            findings,
            on_changed,
            len(written),
            suppressed,
            changed_note,
            version,
            log_lines(arguments.stderr_file),
        )
        with open(arguments.summary_file, "a", encoding="utf-8") as handle:
            handle.write(text)

    write_outputs(
        arguments.outputs_file,
        {
            "findings": len(findings),
            "annotations": len(written),
            "on-changed-lines": on_changed,
        },
    )
    print(
        f"testium: {len(findings)} findings, {on_changed} on the changed lines, "
        f"{len(written)} annotations"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
