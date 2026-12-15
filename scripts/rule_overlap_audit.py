#!/usr/bin/env python3
"""Audit Clash rule sets for DOMAIN-KEYWORD overlaps across rule-providers.

A DOMAIN-KEYWORD in a higher-priority rule set can silently steal traffic from
specific DOMAIN / DOMAIN-SUFFIX rules that live in lower-priority sets (the
"missav" class of bug). This script reports:

* preempt  - keyword set is earlier in the match order and wins over specific
             domain rules in a later set (routing impact).
* shadowed - keyword set is later, so all of its matches are already handled
             by earlier specific rules (dead keyword).

Exit code is 0 even when overlaps are found (advisory). Use --strict to fail.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

DOMAIN_RULE_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD"}
KEYWORD_TYPE = "DOMAIN-KEYWORD"
KEYWORD_LINE_RE = re.compile(r"^\s*-\s*(DOMAIN-KEYWORD)\s*,\s*([^,#\s]+)", re.IGNORECASE)


def load_priority(path: Path) -> list[str]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    priority = data.get("priority") if isinstance(data, dict) else data
    if not isinstance(priority, list) or not priority:
        raise SystemExit("priority file must contain a non-empty 'priority' list: {}".format(path))
    return [str(name).strip() for name in priority]


# rule-provider names that differ from their source file stem
FILE_ALIASES = {
    "User-rules-direct": "User-ruls-direct",
    "User-rules-outside": "User-ruls-outside",
}


def resolve_rule_set_path(root: Path, name: str) -> Path | None:
    stem = FILE_ALIASES.get(name, name)
    candidates = [
        root / "Clash" / "own" / "{}.yaml".format(stem),
        root / "Clash" / "own" / "AI" / "{}.yaml".format(stem),
        root / "Clash" / "Providers" / "Ruleset" / "{}.yaml".format(stem),
        root / "Clash" / "Providers" / "{}.yaml".format(stem),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def load_rules(path: Path, root: Path) -> list[dict]:
    raw_lines = path.read_text(encoding="utf-8").splitlines()
    keyword_lines: list[tuple[int, str]] = []
    for number, line in enumerate(raw_lines, start=1):
        match = KEYWORD_LINE_RE.match(line)
        if match:
            keyword_lines.append((number, match.group(2).strip().lower()))
    keyword_iter = iter(keyword_lines)

    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    items = data.get("payload") or data.get("rules") or []
    rules = []
    for item in items:
        if not isinstance(item, str):
            continue
        parts = [part.strip() for part in item.split(",")]
        if len(parts) < 2:
            continue
        rule_type = parts[0].upper()
        value = parts[1].lower()
        line = None
        if rule_type == KEYWORD_TYPE:
            candidate = next(keyword_iter, None)
            if candidate and candidate[1] == value:
                line = candidate[0]
        rules.append(
            {
                "type": rule_type,
                "value": value,
                "line": line,
                "file": str(path.relative_to(root)),
            }
        )
    return rules


def build_report(root: Path, priority: list[str]) -> dict:
    sets: dict[str, list[dict]] = {}
    missing: list[str] = []
    for name in priority:
        path = resolve_rule_set_path(root, name)
        if path is None:
            missing.append(name)
            continue
        sets[name] = load_rules(path, root)

    domains_by_set = {
        name: [(r["value"], r["file"]) for r in rules if r["type"] in DOMAIN_RULE_TYPES]
        for name, rules in sets.items()
    }

    findings = []
    for index, name in enumerate(priority):
        for rule in sets.get(name, []):
            if rule["type"] != KEYWORD_TYPE:
                continue
            keyword = rule["value"]
            for other_index, other in enumerate(priority):
                if other == name or other not in sets:
                    continue
                matches = [value for value, _ in domains_by_set[other] if keyword in value]
                if not matches:
                    continue
                kind = "preempt" if index < other_index else "shadowed"
                findings.append(
                    {
                        "kind": kind,
                        "keyword": keyword,
                        "provider": name,
                        "priority": index + 1,
                        "file": rule["file"],
                        "line": rule["line"],
                        "target_provider": other,
                        "target_priority": other_index + 1,
                        "match_count": len(matches),
                        "examples": matches[:4],
                    }
                )

    findings.sort(
        key=lambda item: (
            item["kind"] != "preempt",
            int(str(item["priority"])),
            -int(str(item["match_count"])),
            str(item["keyword"]),
        )
    )
    return {
        "priority": priority,
        "missing_rule_sets": missing,
        "findings": findings,
        "summary": {
            "rule_sets": len(sets),
            "keywords": sum(
                1 for rules in sets.values() for r in rules if r["type"] == KEYWORD_TYPE
            ),
            "preempt_pairs": sum(1 for f in findings if f["kind"] == "preempt"),
            "shadowed_pairs": sum(1 for f in findings if f["kind"] == "shadowed"),
        },
    }


def emit_github_annotations(report: dict, limit: int) -> None:
    shown = 0
    for finding in report["findings"]:
        if shown >= limit:
            break
        examples = ", ".join(finding["examples"])
        message = (
            "DOMAIN-KEYWORD '{kw}' in {prov} (priority {pp}) {verb} {n} domain rule(s) in "
            "{other} (priority {op}): {examples}"
        ).format(
            kw=finding["keyword"],
            prov=finding["provider"],
            pp=finding["priority"],
            verb="preempts" if finding["kind"] == "preempt" else "is shadowed by",
            n=finding["match_count"],
            other=finding["target_provider"],
            op=finding["target_priority"],
            examples=examples,
        )
        level = "warning" if finding["kind"] == "preempt" else "notice"
        location = "file={},line={}".format(finding["file"], finding["line"] or 1)
        print("::{} {}::{}".format(level, location, message.replace("%", "%25").replace("\n", " ")))
        shown += 1
    if len(report["findings"]) > shown:
        print("... and {} more finding(s); run the script locally for the full list.".format(len(report["findings"]) - shown))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--priority", type=Path, default=Path(__file__).resolve().parent / "rule-priority.yaml")
    parser.add_argument("--json", type=Path, default=None, help="write the full report as JSON")
    parser.add_argument("--limit", type=int, default=40, help="max annotated findings")
    parser.add_argument("--strict", action="store_true", help="exit 1 when preempt findings exist")
    args = parser.parse_args(argv)

    report = build_report(args.root, load_priority(args.priority))
    summary = report["summary"]
    print(
        "rule-overlap-audit: {rule_sets} rule sets, {keywords} keywords, "
        "{preempt_pairs} preempt pairs, {shadowed_pairs} shadowed pairs".format(**summary)
    )
    if report["missing_rule_sets"]:
        print("warning: rule sets not found on disk: {}".format(", ".join(report["missing_rule_sets"])))

    emit_github_annotations(report, args.limit)

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.strict and summary["preempt_pairs"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
