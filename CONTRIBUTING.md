# Contributing to BoundedScan

Thank you for helping improve BoundedScan. Contributions must preserve the project's defensive, authorization-first boundaries.

## Before opening a change

1. Search existing issues and discussions.
2. Open an issue before large architectural or behavioral changes.
3. Do not submit exploit execution, destructive payloads, credential attacks, authentication bypasses, persistence, evasion, lateral movement or exfiltration features.
4. Never include real credentials, production scan output or data from systems you were not authorized to assess.

## Local checks

Use Python 3.12, Node.js 22, pnpm and Docker Compose v2.

```powershell
cd apps/api
pip install -r requirements-dev.txt
python -m ruff check app tests
python -m pytest --cov=app --cov-report=term-missing

cd ../dashboard
pnpm install --frozen-lockfile
pnpm run build
pnpm run test:e2e

cd ../..
python scripts/check_utf8.py
docker compose --env-file .env.example config --quiet
docker compose --env-file .env.example -f docker-compose.yml -f compose.demo.yml config --quiet
```

## Pull requests

- Keep changes focused and explain the security impact.
- Add tests for new behavior and failure paths.
- Update both READMEs when public behavior changes.
- Preserve deprecated API aliases throughout the `v0.1.x` line.
- Use Conventional Commit-style titles when practical, such as `feat:`, `fix:`, `docs:` or `security:`.

By contributing, you agree that your contribution is licensed under Apache License 2.0.
