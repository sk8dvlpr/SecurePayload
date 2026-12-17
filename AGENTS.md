# SecurePayload — Agent Guide

Library: `sk8dvlpr/securepayload` v3.2.1 | Protocol version: `4`

## Before Any Code Change

1. Read `.claude/skills/securepayload/securepayload-development/SKILL.md`
2. Run GitNexus impact analysis on symbols you will edit — MCP `impact({target: "symbolName", direction: "upstream", repo: "SecurePayload"})` when exposed, else CLI fallback (see GitNexus section below)
3. If touching verify/build/sign/AEAD/replay: read `securepayload-security-review` skill
4. Run `composer test` and `composer stan` before considering work complete
5. Run change detection before commit — MCP `detect_changes({scope: "compare", base_ref: "main", repo: "SecurePayload"})` when exposed, else CLI fallback (see GitNexus section below)

## Security Invariants (Never Break)

- Server derives `method`/`path`/`query` from request input — **NOT** `X-Canonical-Request`
- Replay key excludes timestamp; TTL = `replayTtl + clockSkew`
- HMAC signs plaintext in `both` mode
- All secret/signature comparisons use `hash_equals`
- `signAlg` determined by server config (anti-downgrade) — applies to request **and** response
- `deriveKeys` and `bindHeaders` must match on client and server
- Ed25519 request: client keypair; Ed25519 response: server keypair (`ed25519PublicKeyServerB64` / `ed25519SecretKeyServerB64`)
- Hybrid PQ (`hybrid-mldsa44-ed25519`): requires injected `pqSigner`; wire = Ed25519‖ML-DSA

## Commands

- Install: `composer install`
- Full test: `composer test` (= `vendor/bin/phpunit`)
- Single suite: `vendor/bin/phpunit --testsuite Unit|Integration|Security|Conformance`
- Single file: `vendor/bin/phpunit tests/Unit/SecurePayloadTest.php`
- Single test: `vendor/bin/phpunit --filter testName`
- Static analysis: `composer stan` (= `vendor/bin/phpstan analyse -c phpstan.neon`; level 9/max, path `src`)
- Syntax lint: `composer lint` (= `php tools/lint.php`); CI also runs `find src -name "*.php" -print0 | xargs -0 -n1 php -l`
- Dependency checks: `composer audit:deps` (`composer audit --locked`), `composer unused` (`composer-unused`); `composer-require-checker` dijalankan global (butuh PHP 8.4+): `composer-require-checker check` dengan `composer-require-checker.json`
- Mutation testing (butuh Xdebug/pcov di PHP 8.4): `XDEBUG_MODE=coverage php vendor/bin/infection <path>` atau `composer mutation`; config `infection.json5`
- Regenerate protocol fixtures (needs ext-sodium; deterministic, fixed clock/nonce): `php tools/generate-protocol-fixtures.php`
- Reindex GitNexus: `node .gitnexus/run.cjs analyze`

Local toolchain in this environment: PHP 8.3.30 (ext-sodium: yes), Composer 2.9.4, PHPUnit 10.5.66, PHPStan 2.3.1, Infection 0.35.16, composer-unused 0.9.9

## Testing & CI quirks

- 4 test suites in `tests/` — `Unit`, `Integration`, `Security`, `Conformance` (74 test files). No network/service dependencies: tests are in-process round-trips; KMS uses injected clients.
- Only hard environment requirement: **ext-sodium** (AEAD/Ed25519). No real KMS or network needed for `composer test`.
- Conformance fixtures: `docs/fixtures/v3/` (`keys/`, `primitive/`, `wire/`, `negative/`) + `docs/fixtures/v4/`, loaded via `tests/Conformance/FixtureLoader.php`; generated deterministically by `tools/generate-protocol-fixtures.php`. Node/Go SDKs are byte-exact against v3.
- CI (`.github/workflows/ci.yml`): 4 jobs — `build` (PHP 8.0–8.3: validate → sync lock → install → `php -l` → PHPStan → PHPUnit), `packages` (laravel/symfony/ci4/slim/cli on 8.2), `node-sdk` (Node 20: `npm ci` + lint + test), `go-sdk` (Go 1.22: `go test`). Coverage only in `release.yml` (pcov → clover.xml).
- `composer.lock` IS tracked in git despite the `.gitignore:5` comment ("ignore for libraries") — `sync-composer-lock.yml` auto-commits it when `composer.json` changes.

## Structure

- `src/`: facade `SecurePayload.php` + `Client/RequestBuilder`, `Server/RequestVerifier|ReplayGuard`, `Response/Builder|Verifier`, `File/`, `Protocol/` (Canonical/Digest/Messages/Aead/Hkdf), `Internal/SecurePayloadConfig`, `Interop/Rfc9421Bridge`, `Crypto/PqSignerInterface`, `Http/` (Curl/Psr18), `KMS/` (Local/Vault/Aws/Gcp/Azure + providers + KeyManager), `Observability/` (Prometheus/OTel), `Webhook/`, `ReplayStore/`, `Exceptions/`
- `packages/{laravel,symfony,ci4,slim,cli,node-sdk,go-sdk}` — each with its own lockfile

## Roadmap

Phases 1–18 done. Full plan: `docs/ROADMAP.md`

## SecurePayload Skills

| Task | Skill file |
|------|------------|
| Architecture / how X works | `.claude/skills/securepayload/securepayload-architecture/SKILL.md` |
| Implement feature / fix bug | `.claude/skills/securepayload/securepayload-development/SKILL.md` |
| Plan next phase / scope PR | `.claude/skills/securepayload/securepayload-roadmap/SKILL.md` |
| Security review | `.claude/skills/securepayload/securepayload-security-review/SKILL.md` |
| Framework integration | `.claude/skills/securepayload/securepayload-integration/SKILL.md` |

Note: GitNexus skills and general-purpose `.opencode/skills/` are local-only — see "Local tooling & environment" below.

## Conventions

- Docblocks and exception messages in **Indonesian**
- PHP 8.0+ compatible (`platform.php` pinned to 8.0.28)
- `declare(strict_types=1)`; classes `final`

## Local tooling & environment (not in git)

- `.gitnexus/` is fully gitignored (index, `run.cjs`, `meta.json`) — local only, regenerated by `analyze` (see GitNexus section).
- `.opencode/` (agents + skills) and `opencode.json` are untracked. `opencode.json`: `default_agent: orchestrator`, `subagent_depth: 2`. General-purpose skills in `.opencode/skills/` (9): api-design-standards, code-review-standards, computer-vision-standards, documentation-style, frontend-design, git-conventions, mobile-design, security-checklist, testing-standards.
- `.claude/skills/gitnexus/` (6 skills) is gitignored — local only.
- Global `~/.claude/CLAUDE.md` imports `@RTK.md` (missing); RTK rules (output-compacting, "always prefix commands with rtk") are actually embedded in repo `CLAUDE.md` lines 232–369.

---

<!-- gitnexus:start -->
# GitNexus — Code Intelligence

This project is indexed by GitNexus as **SecurePayload** (3989 symbols, 10769 relationships, 296 execution flows). Use the GitNexus MCP tools to understand code, assess impact, and navigate safely.

> Index stale? Run `node .gitnexus/run.cjs analyze` from the project root — it auto-selects an available runner. No `.gitnexus/run.cjs` yet? `npx gitnexus analyze` (npm 11 crash → `npm i -g gitnexus`; #1939).

## Always Do

- **MUST run impact analysis before editing any symbol.** Before modifying a function, class, or method, run `impact({target: "symbolName", direction: "upstream"})` and report the blast radius (direct callers, affected processes, risk level) to the user.
- **MUST run `detect_changes()` before committing** to verify your changes only affect expected symbols and execution flows. For regression review, compare against the default branch: `detect_changes({scope: "compare", base_ref: "main"})`.
- **MUST warn the user** if impact analysis returns HIGH or CRITICAL risk before proceeding with edits.
- When exploring unfamiliar code, use `query({query: "concept"})` to find execution flows instead of grepping. It returns process-grouped results ranked by relevance.
- When you need full context on a specific symbol — callers, callees, which execution flows it participates in — use `context({name: "symbolName"})`.

## Never Do

- NEVER edit a function, class, or method without first running `impact` on it.
- NEVER ignore HIGH or CRITICAL risk warnings from impact analysis.
- NEVER rename symbols with find-and-replace — use `rename` which understands the call graph.
- NEVER commit changes without running `detect_changes()` to check affected scope.

## Resources

| Resource | Use for |
|----------|---------|
| `gitnexus://repo/SecurePayload/context` | Codebase overview, check index freshness |
| `gitnexus://repo/SecurePayload/clusters` | All functional areas |
| `gitnexus://repo/SecurePayload/processes` | All execution flows |
| `gitnexus://repo/SecurePayload/process/{name}` | Step-by-step execution trace |

## CLI

| Task | Read this skill file |
|------|---------------------|
| Understand architecture / "How does X work?" | `.claude/skills/gitnexus/gitnexus-exploring/SKILL.md` |
| Blast radius / "What breaks if I change X?" | `.claude/skills/gitnexus/gitnexus-impact-analysis/SKILL.md` |
| Trace bugs / "Why is X failing?" | `.claude/skills/gitnexus/gitnexus-debugging/SKILL.md` |
| Rename / extract / split / refactor | `.claude/skills/gitnexus/gitnexus-refactoring/SKILL.md` |
| Tools, resources, schema reference | `.claude/skills/gitnexus/gitnexus-guide/SKILL.md` |
| Index, status, clean, wiki CLI commands | `.claude/skills/gitnexus/gitnexus-cli/SKILL.md` |

<!-- gitnexus:end -->
