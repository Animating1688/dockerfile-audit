#!/usr/bin/env python3
"""Offline, read-only audit of Dockerfiles."""

from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


SECRET_KEY_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)"
)
ENV_ASSIGN_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=([^\s]*)")
APT_INSTALL_RE = re.compile(r"\bapt-get\b[^\n]*\binstall\b")
REMOTE_PIPE_RE = re.compile(
    r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b"
)
ARCHIVE_SUFFIXES = (
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz2",
    ".tar.xz",
    ".txz",
    ".zip",
)


@dataclass
class Issue:
    file: str
    line: int
    severity: str
    code: str
    message: str


@dataclass
class Report:
    root: str
    files_scanned: int = 0
    issues: list[Issue] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for issue in self.issues if issue.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for issue in self.issues if issue.severity == "warning")

    @property
    def passed(self) -> bool:
        return self.error_count == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "issues": [asdict(issue) for issue in self.issues],
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "passed": self.passed,
        }


def _escape_char(lines: list[str]) -> str:
    for line in lines[:5]:
        match = re.match(r"^\s*#\s*escape\s*=\s*(\S)\s*$", line, re.IGNORECASE)
        if match:
            return match.group(1)
    return "\\"


def parse_instructions(text: str) -> list[tuple[int, str, str]]:
    """Parse Dockerfile lines into (start_line, KEYWORD, args)."""
    lines = text.splitlines()
    escape = _escape_char(lines)
    instructions: list[tuple[int, str, str]] = []
    buffer: list[str] = []
    start_line = 0

    def flush() -> None:
        nonlocal buffer
        if not buffer:
            return
        logical = " ".join(part.strip() for part in buffer if part.strip())
        buffer = []
        if not logical:
            return
        parts = logical.split(None, 1)
        keyword = parts[0].upper()
        args = parts[1] if len(parts) > 1 else ""
        instructions.append((start_line, keyword, args))

    for line_number, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not buffer:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = line_number
        buffer.append(raw)
        if raw.rstrip().endswith(escape):
            buffer[-1] = raw.rstrip()[:-1]
            continue
        flush()
    flush()
    return instructions


def _split_args(args: str) -> list[str]:
    text = args.strip()
    if text.startswith("["):
        try:
            value = json.loads(text)
            if isinstance(value, list) and all(isinstance(x, str) for x in value):
                return value
        except json.JSONDecodeError:
            pass
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _strip_flags(tokens: list[str]) -> list[str]:
    index = 0
    while index < len(tokens) and tokens[index].startswith("--"):
        index += 1
    return tokens[index:]


def _is_url(value: str) -> bool:
    return value.startswith("http://") or value.startswith("https://")


def _is_archive(value: str) -> bool:
    lower = value.lower()
    return any(lower.endswith(suffix) for suffix in ARCHIVE_SUFFIXES)


def _env_pairs(keyword: str, args: str) -> list[tuple[str, str]]:
    if keyword == "ARG":
        first = args.strip().split(None, 1)[0] if args.strip() else ""
        if "=" in first:
            key, value = first.split("=", 1)
            return [(key, value)]
        return []
    if "=" in args:
        return ENV_ASSIGN_RE.findall(args)
    parts = args.strip().split(None, 1)
    if len(parts) == 2:
        return [(parts[0], parts[1])]
    return []


def audit_text(text: str, file_label: str = "Dockerfile") -> Report:
    report = Report(root=file_label, files_scanned=1)

    def add(line: int, severity: str, code: str, message: str) -> None:
        report.issues.append(Issue(file_label, line, severity, code, message))

    instructions = parse_instructions(text)
    stages: list[dict[str, Any]] = []
    stage_names: dict[str, int] = {}
    seen_from = False
    current_stage: dict[str, Any] | None = None

    for line, keyword, args in instructions:
        if keyword == "FROM":
            seen_from = True
            tokens = _strip_flags(_split_args(args))
            if not tokens:
                add(line, "error", "DL016", "FROM 指令缺少基础镜像名称。")
                continue
            image = tokens[0]
            stage_name = None
            if len(tokens) >= 3 and tokens[1].upper() == "AS":
                stage_name = tokens[2]
            if stage_name:
                key = stage_name.lower()
                if key in stage_names:
                    add(
                        line,
                        "error",
                        "DL003",
                        f"阶段名 {stage_name!r} 重复（首次出现在第 {stage_names[key]} 行）。",
                    )
                else:
                    stage_names[key] = line
            if image != "scratch" and "$" not in image and "@sha256:" not in image:
                last = image.rsplit("/", 1)[-1]
                if ":" in last:
                    tag = last.rsplit(":", 1)[1]
                    if tag == "latest":
                        add(
                            line,
                            "warning",
                            "DL002",
                            f"基础镜像 {image!r} 使用了 latest 标签；建议固定版本标签以保证可复现构建。",
                        )
                else:
                    add(
                        line,
                        "warning",
                        "DL002",
                        f"基础镜像 {image!r} 未指定版本标签；建议固定版本标签以保证可复现构建。",
                    )
            current_stage = {"line": line, "name": stage_name, "user": None}
            stages.append(current_stage)
            continue

        if not seen_from:
            if keyword != "ARG":
                add(
                    line,
                    "error",
                    "DL014",
                    f"{keyword} 指令出现在第一个 FROM 之前；FROM 之前只允许 ARG。",
                )
            continue

        assert current_stage is not None
        if keyword == "MAINTAINER":
            add(
                line,
                "warning",
                "DL013",
                "MAINTAINER 已废弃；建议改用 LABEL maintainer=...。",
            )
        elif keyword in {"COPY", "ADD"}:
            raw_tokens = _split_args(args)
            has_from = any(token.startswith("--from=") for token in raw_tokens)
            tokens = _strip_flags(raw_tokens)
            if len(tokens) >= 2:
                sources = tokens[:-1]
                if not has_from:
                    for source in sources:
                        normalized = source.replace("\\", "/")
                        parts = [part for part in normalized.split("/") if part]
                        if ".." in parts:
                            add(
                                line,
                                "error",
                                "DL004",
                                f"{keyword} 源路径 {source!r} 包含 ..，可能逃逸构建上下文。",
                            )
                        elif source.startswith("/"):
                            add(
                                line,
                                "warning",
                                "DL005",
                                f"{keyword} 源路径 {source!r} 以 / 开头；建议使用相对构建上下文的路径。",
                            )
                if keyword == "ADD" and not any(
                    _is_url(source) or _is_archive(source) for source in sources
                ):
                    add(
                        line,
                        "warning",
                        "DL006",
                        "ADD 用于本地普通文件；建议改用 COPY，避免隐式行为。",
                    )
        elif keyword == "RUN":
            if REMOTE_PIPE_RE.search(args):
                add(
                    line,
                    "warning",
                    "DL007",
                    "RUN 中通过管道直接执行远程脚本；建议下载后校验再执行。",
                )
            if APT_INSTALL_RE.search(args):
                if not re.search(r"(?:^|\s)(?:-y|--yes|-qy)(?:\s|$)", args):
                    add(
                        line,
                        "warning",
                        "DL008",
                        "apt-get install 缺少 -y/--yes；非交互构建可能卡住。",
                    )
                if "--no-install-recommends" not in args:
                    add(
                        line,
                        "warning",
                        "DL009",
                        "apt-get install 未使用 --no-install-recommends；建议减少不必要依赖。",
                    )
                if not re.search(r"rm\s+-rf\s+/var/lib/apt/lists", args):
                    add(
                        line,
                        "warning",
                        "DL010",
                        "apt-get install 后未清理 /var/lib/apt/lists；建议同一层内删除以减小镜像。",
                    )
        elif keyword == "USER":
            current_stage["user"] = args.strip()
        elif keyword in {"ENV", "ARG"}:
            for key, value in _env_pairs(keyword, args):
                cleaned = value.strip().strip("\"'")
                if (
                    SECRET_KEY_RE.search(key)
                    and cleaned
                    and not cleaned.startswith("$")
                ):
                    add(
                        line,
                        "warning",
                        "DL012",
                        f"{keyword} {key} 看起来包含明文敏感信息；请改用构建密钥或运行时注入。",
                    )

    if not stages:
        add(1, "error", "DL001", "未找到 FROM 指令；Dockerfile 至少需要一个 FROM。")
        return report

    final_stage = stages[-1]
    user = final_stage.get("user")
    if user is None:
        add(
            final_stage["line"],
            "warning",
            "DL011",
            "最终阶段未设置 USER；容器默认以 root 运行，建议切换到非 root 用户。",
        )
    elif user.strip().lower() in {"root", "0", "0:0", "root:root"}:
        add(
            final_stage["line"],
            "warning",
            "DL011",
            f"最终阶段以 root 用户运行（USER {user}）；建议切换到非 root 用户。",
        )
    return report


def discover_dockerfiles(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    if path.is_dir():
        files = [
            item
            for item in path.rglob("*")
            if item.is_file()
            and (
                item.name == "Dockerfile"
                or item.name.startswith("Dockerfile.")
                or item.name.endswith(".dockerfile")
            )
        ]
        return sorted(files)
    raise FileNotFoundError(f"路径不存在: {path}")


def audit_path(path: Path) -> Report:
    files = discover_dockerfiles(path)
    report = Report(root=str(path))
    for item in files:
        text = item.read_text(encoding="utf-8-sig", errors="replace")
        result = audit_text(text, str(item))
        report.files_scanned += 1
        report.issues.extend(result.issues)
    return report


def render_report(report: Report) -> str:
    lines = [
        "Dockerfile audit (offline, read-only):",
        f"- root: {report.root}",
        f"- Dockerfiles scanned: {report.files_scanned}",
        f"- issues: {len(report.issues)} (errors: {report.error_count}, warnings: {report.warning_count})",
    ]
    if report.issues:
        for issue in report.issues:
            lines.append(
                f"- {issue.file}:{issue.line}: {issue.severity} "
                f"[{issue.code}] {issue.message}"
            )
    else:
        lines.append("- issues: none")
    if report.error_count == 0:
        suffix = " (warnings only)" if report.warning_count else ""
        lines.append(f"Result: PASS{suffix}")
    else:
        lines.append(f"Result: FAIL ({report.error_count} error(s))")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline, read-only audit of Dockerfiles."
    )
    parser.add_argument("path", type=Path, help="Dockerfile or directory to scan")
    parser.add_argument("--json", action="store_true", help="Print JSON report")
    args = parser.parse_args(argv)
    try:
        report = audit_path(args.path)
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if report.files_scanned == 0:
        print(
            f"Error: no Dockerfile found under {args.path}",
            file=sys.stderr,
        )
        return 2
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(render_report(report))
    return 1 if report.error_count else 0


if __name__ == "__main__":
    raise SystemExit(main())
