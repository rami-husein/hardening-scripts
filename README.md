# hardening-scripts

Privacy and security hardening scripts for applications, operating systems and
other software. Each script is self-contained, explains what it changes, and can be undone.

## Layout

```
apps/<name>/        per-application scripts (browsers, editors, ...)
os/<distro-or-os>/  operating system hardening (fedora, ubuntu, macos, ...)
network/            router, DNS, firewall, VPN
docs/               shared notes and conventions
```

Create a folder only when there is something to put in it.

## Index

| Path | What it does |
| --- | --- |
| [apps/firefox](apps/firefox) | Interactive Firefox privacy/security hardening via `user.js` |
| [apps/obsidian](apps/obsidian) | Interactive sandbox hardening for the Obsidian Flatpak via Flatpak overrides |

## Conventions for every script

1. **Ask before changing.** Interactive by default, with what each change does and what it might break.
2. **Dry run.** `--dry-run` shows changes without writing.
3. **Non-interactive.** `--yes` applies only the safe, recommended set, so it can run on a fresh machine.
4. **Back up first.** Every modified file gets a timestamped `.bak-*` copy.
5. **Reversible.** `--revert` removes everything the script added.
6. **Idempotent.** Re-running replaces earlier results rather than stacking them.
7. **No dependencies** beyond the standard library of the script's language, and no root unless the target requires it. Say so in the folder's README.
8. **Verify settings exist** for the target version. Don't ship settings you haven't checked.

Each folder has its own `README.md` with usage, what is covered, and what was deliberately left out.
