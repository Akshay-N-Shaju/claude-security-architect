## Summary

<!-- What does this PR change, and why? Link issues with "Closes #123". -->

## Type of change

- [ ] New check / playbook content (`feat`)
- [ ] False-positive trap (`fp`)
- [ ] Bug fix in guidance or scripts (`fix`)
- [ ] Eval case / fixture (`eval`)
- [ ] Documentation (`docs`)
- [ ] CI / tooling (`chore`)

## Area

- [ ] Backend / API
- [ ] Frontend
- [ ] Mobile
- [ ] Cloud / IaC / CI
- [ ] DAST
- [ ] Scripts
- [ ] Reporting / scoring

## How was this tested?

<!-- e.g. "Ran a full audit of OWASP NodeGoat before and after; the skill now reports the NoSQL injection in /login with a correct PoC." -->

## Checklist

- [ ] Branch is named `<type>/<short-description>` and is rebased on `main`
- [ ] Commits follow Conventional Commits
- [ ] Content is defensive: safe PoCs only, with no destructive payloads and no real secrets or third-party targets
- [ ] The authorization gate in `SKILL.md` is unchanged (or the change is explained above)
- [ ] New guidance says what to look for, how to confirm it, and how to fix it
- [ ] Scripts still pass `python3 -m py_compile` and `bash -n`
- [ ] README / CONTRIBUTING updated if behaviour or layout changed
