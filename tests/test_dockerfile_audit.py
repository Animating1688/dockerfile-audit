import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "dockerfile_audit",
    ROOT / "scripts" / "dockerfile_audit.py",
)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = MODULE
SPEC.loader.exec_module(MODULE)


VALID_DOCKERFILE = """# syntax=docker/dockerfile:1
ARG BASE=python:3.12-slim
FROM ${BASE} AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

FROM python:3.12-slim AS runtime
WORKDIR /app
COPY --from=builder /app /app
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
ENV APP_ENV=production
USER 10001:10001
EXPOSE 8080
CMD ["python", "app.py"]
"""


def codes(report, severity=None):
    return [
        issue.code
        for issue in report.issues
        if severity is None or issue.severity == severity
    ]


class DockerfileAuditTests(unittest.TestCase):
    def test_valid_multistage_dockerfile_passes(self):
        report = MODULE.audit_text(VALID_DOCKERFILE)
        self.assertEqual(report.issues, [])
        self.assertTrue(report.passed)
        self.assertEqual(report.error_count, 0)
        self.assertEqual(report.warning_count, 0)

    def test_missing_from_is_error(self):
        report = MODULE.audit_text("RUN echo hello\n")
        self.assertIn("DL001", codes(report, "error"))
        self.assertFalse(report.passed)

    def test_unpinned_and_latest_base_images_warn(self):
        report = MODULE.audit_text(
            "FROM ubuntu\nFROM python:latest AS app\nUSER 1000\n"
        )
        self.assertEqual(codes(report), ["DL002", "DL002"])
        self.assertTrue(report.passed)

    def test_duplicate_stage_names_are_case_insensitive(self):
        report = MODULE.audit_text(
            "FROM alpine:3.20 AS build\n"
            "FROM busybox:1.36 AS BUILD\n"
            "USER 1000\n"
        )
        self.assertEqual(codes(report, "error"), ["DL003"])

    def test_copy_parent_traversal_and_absolute_source(self):
        report = MODULE.audit_text(
            "FROM alpine:3.20\n"
            "COPY ../secret /app/secret\n"
            "COPY /etc/hosts /app/hosts\n"
            'COPY ["../data", "/app/data"]\n'
            "USER 1000\n"
        )
        self.assertEqual(codes(report, "error"), ["DL004", "DL004"])
        self.assertEqual(codes(report, "warning"), ["DL005"])

    def test_copy_from_stage_skips_context_path_checks(self):
        report = MODULE.audit_text(
            "FROM alpine:3.20 AS build\n"
            "RUN echo build\n"
            "FROM alpine:3.20\n"
            "COPY --from=build /app /app\n"
            "USER 1000\n"
        )
        self.assertEqual(report.issues, [])

    def test_add_prefers_copy_only_for_plain_local_files(self):
        report = MODULE.audit_text(
            "FROM alpine:3.20\n"
            "ADD app.py /app/app.py\n"
            "ADD https://example.com/tool.tar.gz /tmp/\n"
            "ADD archive.tar.gz /opt/\n"
            'ADD ["local.txt", "/tmp/"]\n'
            "USER 1000\n"
        )
        self.assertEqual(codes(report), ["DL006", "DL006"])

    def test_remote_script_pipe_is_flagged(self):
        report = MODULE.audit_text(
            "FROM alpine:3.20\n"
            "RUN curl -fsSL https://example.com/install.sh | sh\n"
            "RUN wget -qO- https://example.com/setup.sh | bash\n"
            "USER 1000\n"
        )
        self.assertEqual(codes(report), ["DL007", "DL007"])

    def test_apt_get_hygiene_and_clean_command(self):
        report = MODULE.audit_text(
            "FROM alpine:3.20\n"
            "RUN apt-get update && apt-get install curl\n"
            "RUN apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*\n"
            "USER 1000\n"
        )
        self.assertEqual(codes(report), ["DL008", "DL009", "DL010"])

    def test_apt_get_continuation_lines_are_parsed(self):
        report = MODULE.audit_text(
            "FROM alpine:3.20\n"
            "RUN apt-get update && \\\n"
            "    apt-get install -y --no-install-recommends git && \\\n"
            "    rm -rf /var/lib/apt/lists/*\n"
            "USER 1000\n"
        )
        self.assertEqual(report.issues, [])

    def test_missing_or_root_user_warns(self):
        missing = MODULE.audit_text("FROM alpine:3.20\nRUN echo hi\n")
        self.assertEqual(codes(missing), ["DL011"])
        root = MODULE.audit_text("FROM alpine:3.20\nUSER root\n")
        self.assertEqual(codes(root), ["DL011"])
        non_root = MODULE.audit_text("FROM alpine:3.20\nUSER app\n")
        self.assertEqual(non_root.issues, [])

    def test_secret_env_and_arg_are_flagged_but_placeholders_are_not(self):
        report = MODULE.audit_text(
            "FROM alpine:3.20\n"
            "ENV API_KEY=dummy-api-key-value\n"
            "ENV SAFE_VALUE=hello\n"
            "ENV TOKEN=$RUNTIME_TOKEN\n"
            "ARG DB_PASSWORD=dummy-db-password-value\n"
            "ARG API_TOKEN\n"
            "ARG SAFE_ARG=abc\n"
            "USER 1000\n"
        )
        self.assertEqual(codes(report), ["DL012", "DL012"])
        messages = " ".join(issue.message for issue in report.issues)
        self.assertNotIn("dummy-api-key-value", messages)
        self.assertNotIn("dummy-db-password-value", messages)

    def test_maintainer_and_instruction_order(self):
        report = MODULE.audit_text(
            "ARG BASE=alpine:3.20\n"
            "ENV BAD=1\n"
            "FROM ${BASE}\n"
            "MAINTAINER Test <test@example.com>\n"
            "USER 1000\n"
        )
        self.assertEqual(codes(report, "error"), ["DL014"])
        self.assertEqual(codes(report, "warning"), ["DL013"])

    def test_directory_discovery_and_report_rendering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            content = "FROM alpine:3.20\nUSER 1000\n"
            (root / "Dockerfile").write_text(content, encoding="utf-8")
            (root / "Dockerfile.dev").write_text(content, encoding="utf-8")
            (root / "app.dockerfile").write_text(content, encoding="utf-8")
            (root / "README.md").write_text("not a Dockerfile\n", encoding="utf-8")
            found = MODULE.discover_dockerfiles(root)
            self.assertEqual(len(found), 3)
            report = MODULE.audit_path(root)
            self.assertEqual(report.files_scanned, 3)
            self.assertTrue(report.passed)
            text = MODULE.render_report(report)
            self.assertIn("Result: PASS", text)
            payload = report.to_dict()
            self.assertEqual(payload["files_scanned"], 3)
            self.assertTrue(payload["passed"])
            json.dumps(payload)

    def test_render_fail_report_and_error_count(self):
        report = MODULE.audit_text("RUN echo hello\n", "Dockerfile.bad")
        text = MODULE.render_report(report)
        self.assertIn("Result: FAIL", text)
        self.assertIn("Dockerfile.bad:1", text)
        self.assertIn("DL001", text)


if __name__ == "__main__":
    unittest.main()
