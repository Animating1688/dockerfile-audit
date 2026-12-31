# dockerfile-audit

离线检查 Dockerfile 的常见结构与安全问题，适合在提交代码或触发镜像构建前做一次快速体检。

## 为什么需要它

Dockerfile 不长，但有些问题在构建日志里并不直观：

- 忘记写 `FROM`，或者把 `ENV` 写在第一个 `FROM` 之前；
- 基础镜像用了 `latest` 或没有写标签，导致每次构建结果不可复现；
- 多阶段构建里阶段名重复，后面的阶段引用容易混淆；
- `COPY ../secret /app` 试图读取构建上下文之外的文件；
- 普通本地文件用了 `ADD`，而不是更清晰的 `COPY`；
- `RUN curl ... | sh` 直接执行远程脚本；
- `apt-get install` 缺少 `-y`、缺少 `--no-install-recommends`，或忘记清理 `/var/lib/apt/lists`；
- 最终容器没有设置 `USER`，默认以 root 运行；
- `ENV`/`ARG` 里直接写了明文密码、Token 或 API Key；
- 仍在使用已废弃的 `MAINTAINER`。

这些问题可能带来构建失败、镜像变大、不可复现或安全风险。`dockerfile-audit` 在本地离线扫描 Dockerfile，把问题按文件、行号和规则代码列出来。

## 它做什么

- 解析 Dockerfile 指令，支持反斜杠续行和 `# escape=` 指令；
- 检查文件是否包含 `FROM`，以及第一个 `FROM` 之前是否出现非 `ARG` 指令；
- 检查基础镜像是否缺少标签或使用 `latest`（`scratch` 和使用变量的镜像会跳过）；
- 检查多阶段构建的阶段名是否重复（忽略大小写）；
- 检查 `COPY`/`ADD` 的源路径是否包含 `..` 或以 `/` 开头；`COPY --from=...` 会跳过路径检查；
- 检查 `ADD` 是否用于本地普通文件；URL 和常见归档文件不报此警告；
- 检查 `RUN` 是否通过管道直接执行 `curl`/`wget` 下载的远程脚本；
- 检查 `apt-get install` 是否缺少 `-y`/`--yes`、`--no-install-recommends`，以及是否清理 `/var/lib/apt/lists`；
- 检查最终阶段是否未设置 `USER` 或仍使用 `root`/`0`；
- 检查名称看起来像密码、Token、API Key 的 `ENV`/`ARG` 是否写入了非占位值；
- 检查已废弃的 `MAINTAINER` 指令；
- 支持单个 Dockerfile 或目录递归扫描，输出文本或 JSON 报告。

## 快速开始

```bash
python3 scripts/dockerfile_audit.py /path/to/Dockerfile
python3 scripts/dockerfile_audit.py /path/to/repo
python3 scripts/dockerfile_audit.py /path/to/repo --json
```

目录扫描会查找名为 `Dockerfile`、`Dockerfile.*` 或 `*.dockerfile` 的文件。

退出码：

- `0`：没有错误（可以有警告）；
- `1`：存在错误级别的问题；
- `2`：路径不存在，或目录中没有找到 Dockerfile。

## 检查规则

错误级别的问题会让报告结果为 `FAIL`：

| 代码 | 级别 | 说明 |
| --- | --- | --- |
| `DL001` | error | 未找到 `FROM` 指令 |
| `DL003` | error | 多阶段构建的阶段名重复 |
| `DL004` | error | `COPY`/`ADD` 源路径包含 `..`，可能逃逸构建上下文 |
| `DL014` | error | 第一个 `FROM` 之前出现非 `ARG` 指令 |
| `DL016` | error | `FROM` 缺少基础镜像名称 |

警告级别的问题不影响 `PASS`，但建议处理：

| 代码 | 级别 | 说明 |
| --- | --- | --- |
| `DL002` | warning | 基础镜像未指定标签，或使用了 `latest` |
| `DL005` | warning | `COPY`/`ADD` 源路径以 `/` 开头 |
| `DL006` | warning | 本地普通文件使用 `ADD`，建议改用 `COPY` |
| `DL007` | warning | `RUN` 通过管道直接执行远程脚本 |
| `DL008` | warning | `apt-get install` 缺少 `-y`/`--yes` |
| `DL009` | warning | `apt-get install` 未使用 `--no-install-recommends` |
| `DL010` | warning | `apt-get install` 后未清理 `/var/lib/apt/lists` |
| `DL011` | warning | 最终阶段未设置 `USER` 或以 root 运行 |
| `DL012` | warning | `ENV`/`ARG` 看起来包含明文敏感信息 |
| `DL013` | warning | 使用了已废弃的 `MAINTAINER` |

## 看懂报告

示例 Dockerfile：

```dockerfile
FROM ubuntu
RUN apt-get update && apt-get install curl
```

运行：

```bash
python3 scripts/dockerfile_audit.py Dockerfile
```

输出示例：

```text
Dockerfile audit (offline, read-only):
- root: Dockerfile
- Dockerfiles scanned: 1
- issues: 5 (errors: 0, warnings: 5)
- Dockerfile:1: warning [DL002] 基础镜像 'ubuntu' 未指定版本标签；建议固定版本标签以保证可复现构建。
- Dockerfile:2: warning [DL008] apt-get install 缺少 -y/--yes；非交互构建可能卡住。
- Dockerfile:2: warning [DL009] apt-get install 未使用 --no-install-recommends；建议减少不必要依赖。
- Dockerfile:2: warning [DL010] apt-get install 后未清理 /var/lib/apt/lists；建议同一层内删除以减小镜像。
- Dockerfile:1: warning [DL011] 最终阶段未设置 USER；容器默认以 root 运行，建议切换到非 root 用户。
Result: PASS (warnings only)
```

JSON 模式：

```bash
python3 scripts/dockerfile_audit.py /path/to/repo --json
```

JSON 报告包含 `root`、`files_scanned`、`issues`、`error_count`、`warning_count`、`passed` 字段，适合接入 CI 或二次处理。

## 它不做什么

- 只读、离线，不修改任何文件，不访问网络，不需要 Docker daemon；
- 只使用 Python 标准库；
- 只做静态文本检查，不实际构建镜像，不检查镜像层内容；
- 不解析构建参数或变量的最终值；使用变量作为基础镜像时会跳过版本标签检查；
- 不完整解析 heredoc（`RUN <<EOF`）和所有 BuildKit 扩展语法；
- 不替代完整的 Dockerfile linter 或安全扫描器，只覆盖列出的常见问题。

## 适合谁

- 在提交 Dockerfile 或合并 PR 前想做一次本地快速检查的人；
- 在 QwenPaw 中让助手帮忙审查容器构建文件的人；
- 希望离线检查、不上传私有构建文件的人；
- 需要在 CI 中用 JSON 报告做门禁的人。

## 运行测试

```bash
python3 -m unittest discover -s tests -v
```

## 版本与许可

- 当前版本：`1.0.0`
- 许可：Apache License 2.0（见 `LICENSE`）
