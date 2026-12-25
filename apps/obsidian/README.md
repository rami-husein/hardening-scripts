# Obsidian hardening

Interactive script that tightens the sandbox of the **Flatpak** build of Obsidian (`md.obsidian.Obsidian`). For each of 15 items it shows what it does, what it might break, and whether it's already applied. Sandbox changes are written as per-user Flatpak overrides; two optional items make small reversible edits inside your vaults.

Python 3 standard library plus the `flatpak` CLI, no root. Only the Flatpak build can be sandboxed: an AppImage or .deb runs with all your rights, and the script exits saying so. Only tested on Linux (Fedora, Obsidian 1.16.2 Flatpak).

```
python3 harden-obsidian.py                 # interactive
python3 harden-obsidian.py --dry-run       # ask, change nothing
python3 harden-obsidian.py --yes           # recommended items only, no questions
python3 harden-obsidian.py --yes --include no-network,no-keyring
python3 harden-obsidian.py --list          # current state, vaults and item ids
python3 harden-obsidian.py --revert        # undo everything it added
python3 harden-obsidian.py --vault PATH    # vault folder(s) Obsidian may use (repeatable)
```

Restart Obsidian afterwards.

- **Recommended (default yes):** block home, allow only your vault folder(s), block `/mnt`, `/media`, `/run/media`, clear file-picker (portal) grants, block the GPG and Discord sockets, block the SSH agent, and send deleted notes to the vault's own `.trash` folder.
- **Optional (default no):** block the keyring, cut the network, block audio, drop the X11 fallback, block tray integration, disable community plugins in the vaults, turn off Sync/Publish/Web viewer core plugins.

**Portal grants:** picking a folder in Obsidian's file dialog gives it permanent access outside your overrides. Picking a parent such as home undoes the sandbox. The script clears these grants (they are not restored by `--revert`). Vaults registered through a grant (path starting `/run/flatpak/doc/`) must be reopened from their real folder afterwards.

**Backups and undo:** kept in `~/.local/state/obsidian-hardening/` rather than as `.bak-*` files next to the target, because the overrides live in a shared Flatpak directory.

**Not scriptable:** Restricted Mode (stored inside the app). The script prints a checklist for it, plugin scorecards and keeping the app patched.

Not verified: what Electron does when the keyring is blocked, which is why that item is optional.

**Deleting files:** with home blocked, Obsidian can't reach the system trash (`~/.local/share/Trash`) and deletes fail. The `local-trash` item sets `trashOption` to `local` in each vault's `app.json`, so deleted notes go to `<vault>/.trash`. Revert restores the previous value.
