---
name: dockerfile-audit
description: "离线检查 Dockerfile 的常见结构与安全问题：缺少 FROM、基础镜像未固定版本、重复阶段名、COPY 路径越界、ADD/COPY 选择、远程脚本管道、apt-get 清理、root 用户、明文凭据、MAINTAINER 与指令顺序。当用户说「Dockerfile 检查」「Dockerfile 规范」「镜像构建体检」「latest 标签」「root 用户」「ADD 还是 COPY」时使用。Offline, read-only audit of Dockerfiles for common structure and security issues."
metadata:
  version: "1.0.0"
license: Apache-2.0
---

# Dockerfile Audit

## When to use

Use when a Dockerfile or a repository containing Dockerfiles needs a quick,
offline review before building or committing it. Typical triggers: missing
`FROM`, `latest` base images, duplicate stage names, `COPY` paths escaping the
build context, `ADD` used for plain local files, `curl | sh`, `apt-get` hygiene,
containers running as root, plaintext credentials in `ENV`/`ARG`, deprecated
`MAINTAINER`, or instructions placed before the first `FROM`.

## What it checks

- Missing `FROM` or instructions before the first `FROM` (only `ARG` is allowed there).
- Base images without a tag or with `latest`.
- Duplicate multi-stage names (case-insensitive).
- `COPY`/`ADD` sources containing `..`, or absolute source paths (except `--from=` stage copies).
- `ADD` used for ordinary local files instead of `COPY`.
- `RUN` piping remote `curl`/`wget` output into a shell.
- `apt-get install` missing `-y`/`--yes`, `--no-install-recommends`, or cleanup of `/var/lib/apt/lists`.
- Final stage with no `USER` or with `root`/`0`.
- Secret-looking `ENV`/`ARG` keys with non-placeholder values.
- Deprecated `MAINTAINER` instruction.

## Workflow

```bash
python3 scripts/dockerfile_audit.py /path/to/Dockerfile
python3 scripts/dockerfile_audit.py /path/to/repo
python3 scripts/dockerfile_audit.py /path/to/repo --json
```

For a directory, the script scans `Dockerfile`, `Dockerfile.*` and
`*.dockerfile`. Review the reported file and line, fix the Dockerfile, then
rerun. Exit code is `1` when there are errors, `0` when only warnings or no
issues.

## Boundaries

- Read-only; never modifies files.
- Offline; standard library only; no Docker daemon or network access.
- Static text checks only; does not build images, resolve `ARG`/`FROM` values,
  inspect image contents, or replace a full Dockerfile linter.
- Does not fully parse heredocs (`RUN <<EOF`) or every BuildKit extension.
- External base image tags are not checked against a registry.
