# Contributing to security-architect

Thanks for helping make application security audits better for everyone. Contributions of every size are welcome, from a single grep pattern or false-positive trap to a whole new stack section.

## Ways to contribute

- **Detection gaps**: the skill missed a vulnerability class, bypass, or framework-specific sink.
- **False-positive traps**: the skill flagged something that wasn't exploitable; teach it why.
- **New stack / platform sections**: e.g. Elixir/Phoenix, Kotlin Multiplatform, Deno, Bun, Salesforce Apex.
- **Scripts**: better stack detection, new scanner integrations, output formats.
- **Eval cases**: realistic audit prompts with known vulnerabilities (see `skills/security-architect/evals/`).
- **Docs**: install guides, usage examples, translations.

Not sure where to start? Look for issues labeled [`good first issue`](../../labels/good%20first%20issue) or [`help wanted`](../../labels/help%20wanted).

## Ground rules for content

This is a **defensive** tool. Content should help people find and fix vulnerabilities in systems they own or are authorized to test.

- ✅ Detection patterns, verification steps, safe proof-of-concept payloads (`SLEEP(3)`, `{{7*7}}`, `alert(document.domain)`), and fixes.
- ✅ References to well-known public tools and techniques (OWASP, PortSwigger, MITRE).
- ❌ Weaponized exploits, destructive payloads, malware, DoS tooling, or guidance for attacking third-party systems.
- ❌ Real secrets, real customer data, or vulnerable details of systems you don't own, even in examples. Use obviously fake values (`AKIAEXAMPLE…`).
- Keep the authorization gate in `SKILL.md` intact. PRs that weaken it will not be merged.

Found a vulnerability *in this project's scripts*? Don't open a public issue. See [SECURITY.md](SECURITY.md).

## Branching strategy

We use a simple **trunk-based** model:

- `main` is always releasable. No direct pushes; every change lands through a pull request.
- Work happens in short-lived branches off `main`, named `<type>/<short-description>`:

| Prefix | Use for | Example |
|---|---|---|
| `feat/` | new checks, playbooks, script features | `feat/elixir-phoenix-stack` |
| `fix/` | wrong guidance, script bugs | `fix/detect-stack-pyproject` |
| `docs/` | README, contributing, examples | `docs/windows-install` |
| `fp/` | false-positive traps | `fp/django-orm-extra-safe` |
| `eval/` | eval cases and test fixtures | `eval/graphql-nested-idor` |
| `chore/` | CI, tooling, repo housekeeping | `chore/add-shellcheck` |

- Keep branches small and focused (one topic per PR) and rebase on `main` before opening the PR.
- Releases are tagged from `main` as `vMAJOR.MINOR.PATCH` (SemVer). The version in `.claude-plugin/plugin.json` is bumped in the release PR.

## How to open a pull request

1. **Fork** the repo on GitHub and clone your fork:
   ```bash
   git clone https://github.com/<you>/claude-security-architect.git
   cd claude-security-architect
   git remote add upstream https://github.com/Akshay-N-Shaju/claude-security-architect.git
   ```
2. **Create a branch** from an up-to-date `main`:
   ```bash
   git fetch upstream
   git switch -c feat/my-change upstream/main
   ```
3. **Make your change.** To try the skill locally, link it into your skills folder:
   ```bash
   ln -sfn "$PWD/skills/security-architect" ~/.claude/skills/security-architect
   ```
   Then run an audit against a deliberately vulnerable app (OWASP Juice Shop, NodeGoat, DVWA, DIVA, InsecureBankv2) and check that your change helps.
4. **Run the checks** (same as CI):
   ```bash
   python3 -m py_compile skills/security-architect/scripts/*.py
   bash -n skills/security-architect/scripts/run_scanners.sh
   python3 skills/security-architect/scripts/detect_stack.py .
   ```
5. **Commit** using [Conventional Commits](https://www.conventionalcommits.org/):
   ```
   feat(stacks): add Phoenix/Ecto sinks
   fix(scripts): handle pyproject.toml without dependencies
   docs(readme): add Windows install steps
   ```
   Small, focused commits are preferred over one large one.
6. **Push and open a PR** against `main`:
   ```bash
   git push -u origin feat/my-change
   gh pr create --base main --fill   # or use the GitHub UI
   ```
   Fill in the PR template. Link related issues with `Closes #123`. For specific change types, a dedicated template is available by adding `?template=<name>.md` to the compare URL (or `--template` with `gh pr create`):
   - `playbook.md`: new checks, stack sections, false-positive traps
   - `bugfix.md`: guidance or script fixes
   - `eval.md`: eval cases and fixtures
7. **Review**: `main` is protected, so every PR needs an approving review from a moderator (see `.github/CODEOWNERS`) and passing CI before it can merge. A maintainer will usually review within a week. Address the feedback by pushing new commits to the same branch. PRs are merged by **squash merge** once approved and CI is green.

## Writing style for playbooks

- **Actionable over encyclopedic**: for each item, say what to look for, how to find it fast, how to confirm it, and how to fix it.
- Put *why* something is dangerous in one line. The model using the skill reasons better with reasons than with rules.
- Use real API names (`prisma.$queryRawUnsafe`, `yaml.load`) so the pattern can be grepped.
- Keep `SKILL.md` under ~500 lines. Detail belongs in `references/`.
- Cite a source (OWASP, CWE, vendor advisory) for non-obvious claims.

## Reporting bugs and requesting features

Use the [issue templates](../../issues/new/choose): bug report, detection gap / false positive, or feature request. Please include the stack, the prompt you used, and what you expected.

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). Be kind and assume good intent.
