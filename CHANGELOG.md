# Changelog

## 1.0.0

- Initial release: offline, read-only Dockerfile audit with 15 tests.
- Checks missing FROM, unpinned base images, duplicate stages, COPY/ADD path issues, remote script pipes, apt-get hygiene, final USER, plaintext secrets, deprecated MAINTAINER and instruction ordering.
- Supports single-file or directory scanning with text and JSON reports.
