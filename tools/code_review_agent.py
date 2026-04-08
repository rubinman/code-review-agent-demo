#!/usr/bin/env python3
"""Code Review Agent for CI/CD pipelines.

This agent analyzes a git diff, applies policy-driven rules, and emits a JSON
report suitable for comment bots or pipeline gates.

Design goals:
- No third-party dependencies
- Works with local git repositories
- Supports protected paths, protected symbols, and banned patterns
- Emits structured findings with severities
- Fails the process when blocking findings are present

Example usage:
    python code_review_agent.py \
        --policy code_review_policy.json \
        --base origin/main \
        --head HEAD \
        --output review-report.json

Policy format: JSON. See the embedded example in this file's docstring or the
sample policy file generated alongside it.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field, asdict
from fnmatch import fnmatch
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
BLOCKING_SEVERITIES = {"high", "critical"}


@dataclass
class AddedLine:
    line_no: int
    content: str


@dataclass
class FileDiff:
    path: str
    old_path: Optional[str] = None
    new_path: Optional[str] = None
    added_lines: List[AddedLine] = field(default_factory=list)
    removed_line_count: int = 0
    added_line_count: int = 0
    hunk_count: int = 0


@dataclass
class Finding:
    severity: str
    rule_id: str
    file: str
    line_start: Optional[int]
    line_end: Optional[int]
    message: str
    reason: str
    suggested_fix: str
    confidence: float = 0.9
    details: Dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class Policy:
    version: int = 1
    protected_paths: List[str] = field(default_factory=list)
    protected_symbols: List[str] = field(default_factory=list)
    required_reviewers: List[str] = field(default_factory=list)
    allow_paths: List[str] = field(default_factory=list)
    file_rules: List[Dict[str, object]] = field(default_factory=list)
    banned_regexes: List[str] = field(default_factory=list)
    language_rules: Dict[str, Dict[str, object]] = field(default_factory=dict)
    large_change_threshold: int = 120
    protected_change_threshold: int = 20

    @classmethod
    def from_file(cls, path: Path) -> "Policy":
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            version=raw.get("version", 1),
            protected_paths=list(raw.get("protected_paths", [])),
            protected_symbols=list(raw.get("protected_symbols", [])),
            required_reviewers=list(raw.get("required_reviewers", [])),
            allow_paths=list(raw.get("allow_paths", [])),
            file_rules=list(raw.get("file_rules", [])),
            banned_regexes=list(raw.get("banned_regexes", [])),
            language_rules=dict(raw.get("language_rules", {})),
            large_change_threshold=int(raw.get("large_change_threshold", 120)),
            protected_change_threshold=int(raw.get("protected_change_threshold", 20)),
        )


DEFAULT_BANNED_REGEXES = [
    # Security / operational hazards
    r"\beval\s*\(",
    r"\bexec\s*\(",
    r"\bos\.system\s*\(",
    r"\bsubprocess\.(Popen|call|run|check_output)\s*\(",
    r"\brequests\.(get|post|put|delete|patch)\s*\(",
    r"\bhttpx\.(get|post|put|delete|patch|request)\s*\(",
    r"\bfetch\s*\(",
    # Secrets / credentials
    r"(?i)\b(api[_-]?key|secret|password|token)\b\s*[:=]",
    r"(?i)aws_secret_access_key",
    r"(?i)private_key",
    # Dangerous persistence / mutation clues
    r"\btruncate\s+table\b",
    r"\bdrop\s+table\b",
]

DEFAULT_LANGUAGE_RULES = {
    "python": {
        "controller_path_patterns": ["*controller*.py", "*routes*.py", "*api*.py"],
        "core_path_patterns": ["*core*", "*transaction*", "*security*", "*auth*"],
        "banned_in_controller": [r"\b(cursor\.execute|session\.execute|db\.)"],
        "banned_in_core": [r"\brequests\.", r"\bhttpx\.", r"\burllib\.", r"\bsubprocess\.", r"\bos\.system\("],
    },
    "java": {
        "controller_path_patterns": ["*Controller*.java", "*Resource*.java", "*Endpoint*.java"],
        "core_path_patterns": ["*core*", "*transaction*", "*security*", "*auth*"],
        "banned_in_controller": [r"\bEntityManager\b", r"\bJdbcTemplate\b", r"\bConnection\b"],
        "banned_in_core": [r"\bHttpClient\b", r"\bURL\b", r"\bProcessBuilder\b", r"\bRuntime\.getRuntime\("],
    },
    "typescript": {
        "controller_path_patterns": ["*controller*.ts", "*route*.ts", "*api*.ts", "*handler*.ts"],
        "core_path_patterns": ["*core*", "*transaction*", "*security*", "*auth*"],
        "banned_in_controller": [r"\bdb\.", r"\bprisma\.", r"\bknex\.", r"\bsequelize\."],
        "banned_in_core": [r"\bfetch\(", r"\baxios\.", r"\bexec\(", r"\bchild_process\."],
    },
}


class GitError(RuntimeError):
    pass


class DiffParser:
    @staticmethod
    def parse(diff_text: str) -> List[FileDiff]:
        files: List[FileDiff] = []
        current: Optional[FileDiff] = None
        old_line = new_line = 0
        in_hunk = False

        for raw_line in diff_text.splitlines():
            if raw_line.startswith("diff --git "):
                if current is not None:
                    files.append(current)
                parts = raw_line.split()
                a_path = parts[2][2:] if len(parts) > 2 and parts[2].startswith("a/") else None
                b_path = parts[3][2:] if len(parts) > 3 and parts[3].startswith("b/") else None
                current = FileDiff(path=b_path or a_path or "", old_path=a_path, new_path=b_path)
                old_line = new_line = 0
                in_hunk = False
                continue

            if current is None:
                continue

            if raw_line.startswith("--- "):
                current.old_path = DiffParser._strip_diff_prefix(raw_line[4:])
                continue
            if raw_line.startswith("+++ "):
                current.new_path = DiffParser._strip_diff_prefix(raw_line[4:])
                if current.new_path and current.new_path != "/dev/null":
                    current.path = current.new_path
                continue

            hunk = DiffParser._parse_hunk_header(raw_line)
            if hunk:
                old_line, new_line = hunk
                current.hunk_count += 1
                in_hunk = True
                continue

            if not in_hunk:
                continue

            if raw_line.startswith("\\ No newline at end of file"):
                continue
            if raw_line.startswith("+") and not raw_line.startswith("+++"):
                current.added_lines.append(AddedLine(line_no=new_line, content=raw_line[1:]))
                current.added_line_count += 1
                new_line += 1
                continue
            if raw_line.startswith("-") and not raw_line.startswith("---"):
                current.removed_line_count += 1
                old_line += 1
                continue
            if raw_line.startswith(" "):
                old_line += 1
                new_line += 1
                continue

        if current is not None:
            files.append(current)
        return files

    @staticmethod
    def _strip_diff_prefix(value: str) -> str:
        return value[2:] if value.startswith(("a/", "b/")) else value

    @staticmethod
    def _parse_hunk_header(line: str) -> Optional[Tuple[int, int]]:
        if not line.startswith("@@"):
            return None
        m = re.match(r"@@ -(?P<old_start>\d+)(?:,(?P<old_count>\d+))? \+(?P<new_start>\d+)(?:,(?P<new_count>\d+))? @@", line)
        if not m:
            return None
        return int(m.group("old_start")), int(m.group("new_start"))


class RuleEngine:
    def __init__(self, policy: Policy):
        self.policy = policy
        self.compiled_banned = [re.compile(p) for p in (policy.banned_regexes or DEFAULT_BANNED_REGEXES)]
        self.default_language_rules = DEFAULT_LANGUAGE_RULES

    def review(self, files: Sequence[FileDiff]) -> List[Finding]:
        findings: List[Finding] = []
        for file_diff in files:
            if self._is_path_allowed(file_diff.path):
                continue

            findings.extend(self._check_protected_path(file_diff))
            findings.extend(self._check_large_change(file_diff))
            findings.extend(self._check_banned_patterns(file_diff))
            findings.extend(self._check_symbol_touches(file_diff))
            findings.extend(self._check_language_specific(file_diff))

        return self._dedupe_findings(findings)

    def _is_path_allowed(self, path: str) -> bool:
        return any(fnmatch(path, pattern) for pattern in self.policy.allow_paths)

    def _is_protected(self, path: str) -> bool:
        return any(fnmatch(path, pattern) for pattern in self.policy.protected_paths)

    def _file_language(self, path: str) -> Optional[str]:
        suffix = Path(path).suffix.lower()
        if suffix == ".py":
            return "python"
        if suffix == ".java":
            return "java"
        if suffix in {".ts", ".tsx", ".js", ".jsx"}:
            return "typescript"
        return None

    def _check_protected_path(self, file_diff: FileDiff) -> List[Finding]:
        if not self._is_protected(file_diff.path):
            return []

        severity = "critical" if file_diff.added_line_count + file_diff.removed_line_count > self.policy.protected_change_threshold else "high"
        return [
            Finding(
                severity=severity,
                rule_id="protected-path-edit",
                file=file_diff.path,
                line_start=1 if file_diff.added_lines else None,
                line_end=file_diff.added_lines[-1].line_no if file_diff.added_lines else None,
                message="Protected core path was modified.",
                reason=(
                    "This file matches a protected area and changes may affect core behavior, "
                    "correctness, or security-sensitive logic."
                ),
                suggested_fix="Move the change out of the protected path or obtain the required core/architecture approval.",
                confidence=0.98,
                details={
                    "added_lines": file_diff.added_line_count,
                    "removed_lines": file_diff.removed_line_count,
                },
            )
        ]

    def _check_large_change(self, file_diff: FileDiff) -> List[Finding]:
        total = file_diff.added_line_count + file_diff.removed_line_count
        if total < self.policy.large_change_threshold:
            return []
        severity = "medium"
        if self._is_protected(file_diff.path):
            severity = "high"
        return [
            Finding(
                severity=severity,
                rule_id="large-change",
                file=file_diff.path,
                line_start=1 if file_diff.added_lines else None,
                line_end=file_diff.added_lines[-1].line_no if file_diff.added_lines else None,
                message="Large change detected; elevated review recommended.",
                reason="Large diffs often hide regressions and make it harder to reason about correctness.",
                suggested_fix="Split the change into smaller, reviewable commits or add focused tests and design notes.",
                confidence=0.72,
                details={"changed_lines": total},
            )
        ]

    def _check_banned_patterns(self, file_diff: FileDiff) -> List[Finding]:
        findings: List[Finding] = []
        for added in file_diff.added_lines:
            for pattern in self.compiled_banned:
                if pattern.search(added.content):
                    findings.append(
                        Finding(
                            severity="high",
                            rule_id="banned-pattern",
                            file=file_diff.path,
                            line_start=added.line_no,
                            line_end=added.line_no,
                            message=f"Potentially unsafe or disallowed pattern matched: {pattern.pattern}",
                            reason="The agent is configured to block changes that resemble unsafe execution, secrets, or other disallowed operations.",
                            suggested_fix="Replace the risky operation with an approved abstraction or remove the sensitive literal.",
                            confidence=0.93,
                            details={"matched_line": added.content.strip(), "regex": pattern.pattern},
                        )
                    )
                    break
        return findings

    def _check_symbol_touches(self, file_diff: FileDiff) -> List[Finding]:
        if not self.policy.protected_symbols:
            return []
        findings: List[Finding] = []
        symbol_regexes = [re.compile(rf"\b{re.escape(symbol)}\b") for symbol in self.policy.protected_symbols]
        for added in file_diff.added_lines:
            for rx in symbol_regexes:
                if rx.search(added.content):
                    findings.append(
                        Finding(
                            severity="high",
                            rule_id="protected-symbol-touch",
                            file=file_diff.path,
                            line_start=added.line_no,
                            line_end=added.line_no,
                            message="Protected symbol referenced or modified.",
                            reason="Changes involving protected symbols require explicit review because they often represent critical contracts or invariants.",
                            suggested_fix="Avoid editing protected symbols directly; introduce a wrapper, extension point, or approved migration path.",
                            confidence=0.9,
                            details={"symbol": rx.pattern},
                        )
                    )
                    break
        return findings

    def _check_language_specific(self, file_diff: FileDiff) -> List[Finding]:
        language = self._file_language(file_diff.path)
        if not language:
            return []

        rules = self.default_language_rules.get(language, {})
        if not rules:
            return []

        findings: List[Finding] = []
        controller_patterns = rules.get("controller_path_patterns", [])
        core_patterns = rules.get("core_path_patterns", [])
        controller_context = any(fnmatch(file_diff.path, p) for p in controller_patterns)
        core_context = any(fnmatch(file_diff.path, p) for p in core_patterns)

        if controller_context:
            for added in file_diff.added_lines:
                for pattern in rules.get("banned_in_controller", []):
                    if re.search(pattern, added.content):
                        findings.append(
                            Finding(
                                severity="medium",
                                rule_id="layer-violation-controller",
                                file=file_diff.path,
                                line_start=added.line_no,
                                line_end=added.line_no,
                                message="Potential layer violation in controller/route code.",
                                reason="Controllers and routes should generally delegate persistence and business logic to lower layers.",
                                suggested_fix="Move the persistence or business logic into a service or repository layer.",
                                confidence=0.81,
                                details={"matched_line": added.content.strip(), "pattern": pattern},
                            )
                        )
                        break

        if core_context:
            for added in file_diff.added_lines:
                for pattern in rules.get("banned_in_core", []):
                    if re.search(pattern, added.content):
                        findings.append(
                            Finding(
                                severity="high",
                                rule_id="layer-violation-core",
                                file=file_diff.path,
                                line_start=added.line_no,
                                line_end=added.line_no,
                                message="Potential external I/O or process execution inside core logic.",
                                reason="Core modules should avoid network, shell, and transport concerns unless explicitly designed for them.",
                                suggested_fix="Extract I/O to adapters or infrastructure code and keep the core layer deterministic.",
                                confidence=0.86,
                                details={"matched_line": added.content.strip(), "pattern": pattern},
                            )
                        )
                        break

        return findings

    @staticmethod
    def _dedupe_findings(findings: Sequence[Finding]) -> List[Finding]:
        seen = set()
        unique: List[Finding] = []
        for finding in findings:
            key = (
                finding.rule_id,
                finding.file,
                finding.line_start,
                finding.line_end,
                finding.message,
                finding.severity,
            )
            if key in seen:
                continue
            seen.add(key)
            unique.append(finding)
        return unique


class GitDiffLoader:
    @staticmethod
    def diff(repo: Path, base: str, head: str) -> str:
        cmd = [
            "git",
            "-C",
            str(repo),
            "diff",
            "--no-ext-diff",
            "--no-color",
            "--unified=0",
            f"{base}...{head}",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise GitError(proc.stderr.strip() or proc.stdout.strip() or "git diff failed")
        return proc.stdout


class ReportWriter:
    @staticmethod
    def build(report_meta: Dict[str, object], findings: Sequence[Finding], files: Sequence[FileDiff]) -> Dict[str, object]:
        severity_counts = {level: 0 for level in SEVERITY_ORDER}
        for finding in findings:
            severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1

        blocking = [f for f in findings if f.severity in BLOCKING_SEVERITIES]
        review_status = "failed" if blocking else ("warning" if findings else "passed")

        return {
            "meta": report_meta,
            "summary": {
                "status": review_status,
                "total_files": len(files),
                "total_findings": len(findings),
                "blocking_findings": len(blocking),
                "severity_counts": severity_counts,
            },
            "findings": [f.to_dict() for f in findings],
            "files": [
                {
                    "path": fd.path,
                    "old_path": fd.old_path,
                    "new_path": fd.new_path,
                    "added_line_count": fd.added_line_count,
                    "removed_line_count": fd.removed_line_count,
                    "hunk_count": fd.hunk_count,
                }
                for fd in files
            ],
        }

    @staticmethod
    def write_json(path: Path, report: Dict[str, object]) -> None:
        path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")

    @staticmethod
    def print_human(report: Dict[str, object]) -> None:
        summary = report["summary"]
        print(f"Review status: {summary['status']}")
        print(f"Files reviewed: {summary['total_files']}")
        print(f"Findings: {summary['total_findings']} (blocking: {summary['blocking_findings']})")
        if not report["findings"]:
            return
        print()
        for finding in report["findings"]:
            line = finding.get("line_start")
            loc = f":{line}" if line is not None else ""
            print(f"- [{finding['severity'].upper()}] {finding['file']}{loc} ({finding['rule_id']})")
            print(f"  {finding['message']}")
            print(f"  {finding['reason']}")
            print(f"  Fix: {finding['suggested_fix']}")


class CodeReviewAgent:
    def __init__(self, repo: Path, policy: Policy, base: str, head: str):
        self.repo = repo
        self.policy = policy
        self.base = base
        self.head = head
        self.rule_engine = RuleEngine(policy)

    def run(self) -> Dict[str, object]:
        diff_text = GitDiffLoader.diff(self.repo, self.base, self.head)
        files = DiffParser.parse(diff_text)
        findings = self.rule_engine.review(files)
        return ReportWriter.build(
            report_meta={
                "repo": str(self.repo),
                "base": self.base,
                "head": self.head,
                "policy_version": self.policy.version,
            },
            findings=findings,
            files=files,
        )


def load_policy(path: Path) -> Policy:
    if not path.exists():
        raise FileNotFoundError(f"Policy file not found: {path}")
    return Policy.from_file(path)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Policy-driven code review agent for CI/CD pipelines")
    parser.add_argument("--repo", default=".", help="Path to the git repository")
    parser.add_argument("--base", required=True, help="Base git ref (e.g. origin/main)")
    parser.add_argument("--head", required=True, help="Head git ref (e.g. HEAD or PR SHA)")
    parser.add_argument("--policy", required=True, help="Path to JSON policy file")
    parser.add_argument("--output", default="review-report.json", help="Path to write JSON report")
    parser.add_argument("--human", action="store_true", help="Also print a human-readable summary")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    repo = Path(args.repo).resolve()
    policy_path = Path(args.policy).resolve()
    output_path = Path(args.output).resolve()

    try:
        policy = load_policy(policy_path)
        agent = CodeReviewAgent(repo=repo, policy=policy, base=args.base, head=args.head)
        report = agent.run()
        ReportWriter.write_json(output_path, report)
        if args.human:
            ReportWriter.print_human(report)

        blocking = report["summary"]["blocking_findings"]
        return 1 if blocking else 0

    except (FileNotFoundError, GitError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        err = {"error": str(exc)}
        try:
            output_path.write_text(json.dumps(err, indent=2), encoding="utf-8")
        except Exception:
            pass
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
