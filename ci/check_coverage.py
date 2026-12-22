"""Validate and relocate coverage reports produced by the qualification run.

backend: Cobertura XML from coverage.py; frontend: LCOV from the Node test runner.
Only a runner prefix ending in "/source/" is removed. Every covered file must be a
relative path inside the allowed roots and exist in the checked-out commit.
Exit 0: valid, report written. Exit 2: refused.
"""
from __future__ import annotations

import argparse
import os
import posixpath
import re
import sys
import xml.etree.ElementTree as ET

MAX_REPORT = 64 * 1024 * 1024
RUNNER_PREFIX = re.compile(r"^/.*?/source/")


class Refused(Exception):
    pass


def _relative(path: str, roots: tuple[str, ...]) -> str:
    path = RUNNER_PREFIX.sub("", path)
    normal = posixpath.normpath(path)
    if path.startswith("/") or normal.startswith("../") or normal == ".." or "\\" in path or "\0" in path:
        raise Refused(f"path not allowed: {path!r}")
    if not any(normal == r or normal.startswith(r + "/") for r in roots):
        raise Refused(f"path outside {roots}: {normal!r}")
    return normal


def context(path: str, expected: dict[str, str]) -> None:
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    values = dict(line.split("=", 1) for line in lines if "=" in line)
    if len(values) != len(lines):
        raise Refused("malformed qualification context")
    for key, value in expected.items():
        if values.get(key) != value:
            raise Refused(f"context {key}={values.get(key)!r}, expected {value!r}")


def backend(report: str, root: str, output: str, roots=("app", "alembic", "scripts")) -> int:
    if not 0 < os.path.getsize(report) <= MAX_REPORT:
        raise Refused("coverage.xml empty or too large")
    with open(report, "rb") as handle:
        data = handle.read()
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise Refused("DTD or entity in coverage.xml")
    tree = ET.ElementTree(ET.fromstring(data))
    top = tree.getroot()
    if top.tag != "coverage" or not 0.0 <= float(top.get("line-rate", "-1")) <= 1.0 or int(top.get("lines-valid", "0")) <= 0:
        raise Refused("not a coverage.py Cobertura report")
    sources = top.findall("./sources/source")
    if not sources:
        raise Refused("no <source> in coverage.xml")
    for node in sources:
        node.text = _relative((node.text or "").strip(), roots)
    names = [s.text for s in sources]
    if len(set(names)) != len(names):
        raise Refused("duplicate <source>")
    files = [c.get("filename", "") for c in top.iter("class")]
    if not files:
        raise Refused("no covered file")
    for name in files:
        if name.startswith("/") or ".." in name.split("/") or not name:
            raise Refused(f"covered file path not allowed: {name!r}")
        if not any(os.path.isfile(os.path.join(root, s, name)) for s in names):
            raise Refused(f"covered file not in the source: {name!r}")
    tree.write(output, encoding="utf-8", xml_declaration=True)
    return len(files)


def frontend(report: str, root: str, output: str, roots=("src", "scripts")) -> int:
    if not 0 < os.path.getsize(report) <= MAX_REPORT:
        raise Refused("lcov.info empty or too large")
    with open(report, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    out, files, open_record = [], 0, False
    for line in lines:
        if line.startswith("SF:"):
            if open_record:
                raise Refused("record without end_of_record")
            name = _relative(line[3:], roots)
            if not os.path.isfile(os.path.join(root, name)):
                raise Refused(f"covered file not in the source: {name!r}")
            line, open_record, files = "SF:" + name, True, files + 1
        elif line == "end_of_record":
            if not open_record:
                raise Refused("end_of_record without SF")
            open_record = False
        elif line.startswith("DA:") and not re.fullmatch(r"DA:\d+,\d+(,.*)?", line):
            raise Refused(f"malformed DA line: {line[:40]!r}")
        out.append(line)
    if open_record or files == 0:
        raise Refused("lcov.info truncated or empty")
    with open(output, "w", encoding="utf-8") as handle:
        handle.write("\n".join(out) + "\n")
    return files


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("component", choices=("backend", "frontend"))
    parser.add_argument("--report", required=True)
    parser.add_argument("--root", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--context", required=True)
    parser.add_argument("--expect", action="append", default=[], help="key=value expected in the context")
    args = parser.parse_args(argv)
    try:
        context(args.context, dict(item.split("=", 1) for item in args.expect))
        count = (backend if args.component == "backend" else frontend)(args.report, args.root, args.output)
    except (Refused, ET.ParseError, ValueError, OSError) as exc:
        print(f"COVERAGE_CHECK=REFUSED {exc}", file=sys.stderr)
        return 2
    print(f"COVERAGE_FILES_RESOLVED={count}/{count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
