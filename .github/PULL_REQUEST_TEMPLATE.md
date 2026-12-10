## What and why

<!-- One change. What it does, and the problem it solves. -->

Closes #

## Checks

<!-- CI runs the full gate. List the focused checks you ran, such as `python3 tools/check.py --suite quick`, a test family, or `--suite controls`. A change to only Markdown needs none. -->

- Focused checks:
- [ ] The title is a Conventional Commit; it becomes the squash-merge subject
- [ ] Safeguard tests added or changed (security bounds, authorization, replay, durability, restore, enrollment gating): each has a negative control
- [ ] Dependencies unchanged, or the change was agreed first and `docs/NOTICES.txt` and the `external_packages` list in `tools/rust-health-baseline.json` are updated
- [ ] No secrets, real keys or certificates, real hostnames (use `example.com`), personal paths, or real reader data
