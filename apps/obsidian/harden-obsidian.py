#!/usr/bin/env python3
"""Interactive Obsidian (Flatpak) sandbox hardening.

Walks you through each setting: what it does, what it might break, and whether it
is already applied. Sandbox settings are written as per-user Flatpak overrides;
vault settings are small, reversible edits inside the vault. No root needed.
Nothing is changed until you confirm.

  harden-obsidian.py                  interactive (the normal way)
  harden-obsidian.py --dry-run        ask the questions, change nothing
  harden-obsidian.py --yes            no questions: apply only the recommended (safe) items
  harden-obsidian.py --yes --include no-network,no-keyring
                                      ... plus specific optional items by id
  harden-obsidian.py --list           show current state, vaults and item ids
  harden-obsidian.py --revert         undo everything this script added
  harden-obsidian.py --vault PATH     vault folder(s) Obsidian may access (repeatable);
                                      detected from Obsidian's own config otherwise

Only the Flatpak build can be sandboxed. An AppImage or .deb runs with all your
rights and there is nothing for this script to restrict.

Re-running is safe: the previous run is undone first, then your new answers are
applied. Only entries this script added are ever removed (your own overrides stay).
Restart Obsidian afterwards. Backups and the undo record live in
~/.local/state/obsidian-hardening/.
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import time
from dataclasses import dataclass, field
from pathlib import Path

APP_ID = "md.obsidian.Obsidian"
CTX, BUS = "Context", "Session Bus Policy"
PORTAL_PREFIX = "/run/flatpak/doc/"
PLUGINS_DISABLED_SUFFIX = ".harden-disabled"
ABSENT = "\u0000absent"  # json_edits marker: key did not exist before


@dataclass
class Item:
    id: str
    cat: str
    title: str
    what: str
    breaks: str  # "" = nothing known
    default: bool  # recommended?
    # flatpak settings: (group, key, value). Context lists: key=filesystems/sockets/shared,
    # value=one token. Bus policy: key=bus name, value=policy.
    settings: list = field(default_factory=list)
    kind: str = "flatpak"  # flatpak | vaultgrant | portal | plugins | coreplugins | localtrash


I = Item
NET_CORE = ("sync", "publish", "webviewer")
ITEMS = [
    # ---------------------------------------------------------------- Files
    I("no-home", "File access", "Block access to your home folder",
      "By default the Flathub build can read and write your whole home folder (documents, "
      "keys, browser profiles, dotfiles). This removes that. Obsidian then only sees the "
      "vault folder(s) granted below.",
      "Vaults outside the folders you allow can't be opened.", True,
      [(CTX, "filesystems", "!home")]),
    I("vault-only", "File access", "Allow only your vault folder(s)",
      "Grants read/write to just the vault folder(s) you name, and nothing else in your home.",
      "Adding a vault later means re-running this script (or a flatpak override).", True, [], "vaultgrant"),
    I("no-removable", "File access", "Block /mnt, /media and /run/media",
      "Mounted drives and USB sticks are otherwise readable and writable by Obsidian.",
      "Vaults stored on external or network drives stop opening (grant them explicitly with --vault).",
      True, [(CTX, "filesystems", "!/mnt"), (CTX, "filesystems", "!/media"),
             (CTX, "filesystems", "!/run/media")]),
    I("no-portal-grants", "File access", "Forget file-picker grants Obsidian has collected",
      "Choosing a folder in Obsidian's open/save dialog gives it permanent access to that "
      "folder through the portal, outside your overrides. Picking a parent folder (such as "
      "home) silently undoes the sandbox. This clears them all.",
      "A vault that Obsidian registered through the picker (its path starts with "
      "/run/flatpak/doc/) stops opening until you re-open it from its real folder. "
      "Also clears that app's notification/other portal permissions. Not restored by --revert.",
      True, [], "portal"),
    I("no-gpg", "File access", "Block the GPG agent socket",
      "Stops Obsidian (and plugins) using your GPG keys to sign or decrypt.",
      "Git plugin can't sign commits with GPG.", True,
      [(CTX, "filesystems", "!xdg-run/gnupg")]),
    I("no-discord", "File access", "Block the Discord socket",
      "Only needed for the Discord Rich Presence plugin.",
      "Rich Presence stops working.", True,
      [(CTX, "filesystems", "!xdg-run/app/com.discordapp.Discord")]),

    # ---------------------------------------------------------------- Credentials
    I("no-ssh-agent", "Credentials and keys", "Block your SSH agent",
      "Without this any plugin can authenticate as you to GitHub, servers and anything else "
      "your loaded SSH keys unlock.",
      "Git push/pull over SSH from inside Obsidian stops working (HTTPS remotes still work).",
      True, [(CTX, "sockets", "!ssh-auth")]),
    I("no-keyring", "Credentials and keys", "Block your keyring (Secret Service and KWallet)",
      "Stops Obsidian asking the system keyring for stored secrets.",
      "Plugins that keep credentials in the keyring stop finding them. Electron may fall back "
      "to a weaker local store for its own secrets (unverified).",
      False, [(BUS, "org.freedesktop.secrets", "none"), (BUS, "org.kde.kwalletd6", "none")]),

    # ---------------------------------------------------------------- Network
    I("no-network", "Network (aggressive)", "Cut Obsidian off from the network",
      "The strongest protection against a bad plugin or document sending your notes "
      "somewhere: Obsidian has no network at all.",
      "No Obsidian Sync or Publish, no browsing/installing/updating community plugins or "
      "themes, no web viewer, no link previews or images from the web. Turn it off again "
      "(--revert or re-run) when you need to install a plugin.",
      False, [(CTX, "shared", "!network")]),

    # ---------------------------------------------------------------- Devices
    I("no-audio", "Devices and desktop", "Block audio (and the microphone)",
      "Removes the sound server socket, so nothing in Obsidian can record or play sound.",
      "Audio recorder plugin and embedded audio/video playback stop working.", False,
      [(CTX, "sockets", "!pulseaudio")]),
    I("no-x11", "Devices and desktop", "Wayland only (drop the X11 fallback)",
      "Apps on X11 can watch other windows and keystrokes; Wayland doesn't allow that. "
      "This removes Obsidian's ability to fall back to X11.",
      "Obsidian won't start in an X11 session.", False,
      [(CTX, "sockets", "!fallback-x11")]),
    I("no-tray", "Devices and desktop", "Block the system-tray integration",
      "Only needed for the obsidian-tray plugin.",
      "Tray icon plugins stop working.", False,
      [(BUS, "org.kde.StatusNotifierWatcher", "none"),
       (BUS, "org.freedesktop.StatusNotifierItem-2-1", "none")]),

    # ---------------------------------------------------------------- Vault
    I("disable-plugins", "Inside your vaults", "Disable all community plugins in the vault(s)",
      "Renames each vault's .obsidian/community-plugins.json so no community plugin loads. "
      "Plugins stay installed; --revert (or re-run) renames it back.",
      "Everything those plugins do stops until reverted.", False, [], "plugins"),
    I("core-net", "Inside your vaults", "Turn off core plugins that use the network",
      "Switches off Sync, Publish and Web viewer in each vault's core-plugins.json (only "
      "the ones currently on).",
      "Obsidian Sync/Publish and the built-in web browser pane stop working.", False, [], "coreplugins"),
    I("local-trash", "Inside your vaults", "Delete files to the vault's own .trash folder",
      "With home blocked, Obsidian can't reach the system trash (~/.local/share/Trash), so deleting a "
      "file or folder fails. This sets 'Deleted files' to 'Move to Obsidian trash', which keeps "
      "deleted notes in a .trash folder inside the vault. Needed whenever 'Block access to your home "
      "folder' is on.",
      "Deleted notes sit in <vault>/.trash until you empty it yourself.", True, [], "localtrash"),
]
ITEM_BY_ID = {i.id: i for i in ITEMS}

MANUAL = """\
Things this script can't set (do them in Obsidian):
  * Settings > Community plugins: keep Restricted mode ON unless you need a plugin. It is
    stored inside the app, not in a file, so it can't be scripted.
  * Before enabling any plugin, check its scorecard at community.obsidian.md. Plugins run
    with all of Obsidian's access, and Obsidian can't restrict them.
  * In file pickers choose the vault folder itself, never a parent such as home.
  * Keep passwords and keys out of vaults, especially synced or git-tracked ones.
  * Keep it patched:  flatpak update md.obsidian.Obsidian"""


# ------------------------------------------------------------------ small helpers
def sh(*args):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""


def die(msg):
    sys.exit(f"error: {msg}")


def state_dir():
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "obsidian-hardening"


def overrides_file(app):
    base = os.environ.get("FLATPAK_USER_DIR") or (Path.home() / ".local/share/flatpak")
    return Path(base) / "overrides" / app


def state_file(app):
    return state_dir() / f"{app}.state.json"


def load_state(app):
    try:
        return json.loads(state_file(app).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_state(app, st):
    state_file(app).parent.mkdir(parents=True, exist_ok=True)
    if st:
        state_file(app).write_text(json.dumps(st, indent=1), encoding="utf-8")
    elif state_file(app).exists():
        state_file(app).unlink()


def backup(path: Path):
    if path.exists():
        d = state_dir() / "backups"
        d.mkdir(parents=True, exist_ok=True)
        dst = d / f"{time.strftime('%Y%m%d-%H%M%S')}__{str(path).strip('/').replace('/', '_')}"
        shutil.copy2(path, dst)
        return dst


# ------------------------------------------------------------------ flatpak keyfile
def kf_parse(text):
    d, g = {}, None
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            g = s[1:-1]
            d.setdefault(g, {})
        elif g is not None and "=" in s:
            k, v = s.split("=", 1)
            d[g][k.strip()] = v.strip()
    return d


def kf_dump(d):
    out = []
    for g, kv in d.items():
        if kv:
            out.append(f"[{g}]")
            out += [f"{k}={v}" for k, v in kv.items()]
            out.append("")
    return "\n".join(out)


def split(v):
    return [x for x in v.split(";") if x]


def has(kf, s):
    g, k, v = s
    if g == BUS:
        return kf.get(g, {}).get(k) == v
    return v in split(kf.get(g, {}).get(k, ""))


def add(kf, s):
    """Apply one setting. Returns (changed, old_value)."""
    g, k, v = s
    sec = kf.setdefault(g, {})
    if g == BUS:
        old = sec.get(k)
        if old == v:
            return False, None
        sec[k] = v
        return True, old
    lst = split(sec.get(k, ""))
    if v in lst:
        return False, None
    sec[k] = ";".join(lst + [v]) + ";"
    return True, None


def remove(kf, s, old=None):
    g, k, v = s
    sec = kf.get(g, {})
    if g == BUS:
        if sec.get(k) == v:
            if old is None:
                del sec[k]
            else:
                sec[k] = old
        return
    lst = [x for x in split(sec.get(k, "")) if x != v]
    if lst:
        sec[k] = ";".join(lst) + ";"
    else:
        sec.pop(k, None)


def effective_ok(eff, s):
    g, k, v = s
    if g == BUS:
        return eff.get(g, {}).get(k) in (None, "none") if v == "none" else eff.get(g, {}).get(k) == v
    names = {t.split(":")[0].rstrip("/") for t in split(eff.get(g, {}).get(k, ""))}
    name = v.lstrip("!").split(":")[0].rstrip("/")
    return (name not in names) if v.startswith("!") else (name in names)


# ------------------------------------------------------------------ app discovery
def installed(app):
    return sh("flatpak", "info", app)[0] == 0


def is_running(app):
    return app in sh("flatpak", "ps", "--columns=application")[1].split()


def config_dir(app):
    return Path.home() / ".var/app" / app / "config/obsidian"


def find_vaults(app):
    """(real vault dirs, vault paths that only exist through a file-picker grant)."""
    real, portal = [], []
    try:
        data = json.loads((config_dir(app) / "obsidian.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return real, portal
    for v in data.get("vaults", {}).values():
        p = v.get("path", "")
        if p.startswith(PORTAL_PREFIX):
            portal.append(p)
        elif p and Path(p).is_dir():
            real.append(Path(p))
    return real, portal


def portal_grants(app):
    out = []
    for line in sh("flatpak", "permissions")[1].splitlines():
        cols = line.split("\t")
        if len(cols) >= 4 and cols[0] == "documents" and cols[2] == app:
            m = re.search(r"b'([^']*)'", cols[4]) if len(cols) > 4 else None
            out.append((cols[1], m.group(1) if m else "?"))
    return out


def plugins_enabled(vault: Path):
    f = vault / ".obsidian/community-plugins.json"
    try:
        return json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []


def fs_token(p: Path):
    p = p.expanduser().resolve()
    if any(c in str(p) for c in ";\\\n"):
        die(f"unsupported character in path: {p}")
    try:
        return "~/" + str(p.relative_to(Path.home()))
    except ValueError:
        return str(p)


# ------------------------------------------------------------------ status
def item_settings(it, vaults):
    if it.kind == "vaultgrant":
        return [(CTX, "filesystems", fs_token(v)) for v in vaults]
    return it.settings


def status(it, kf, vaults, app):
    if it.kind == "portal":
        n = len(portal_grants(app))
        return "ALREADY APPLIED (no grants)" if n == 0 else f"not applied ({n} grant(s) stored)"
    if it.kind == "plugins":
        on = sum(len(plugins_enabled(v)) for v in vaults)
        gone = any((v / (".obsidian/community-plugins.json" + PLUGINS_DISABLED_SUFFIX)).exists() for v in vaults)
        return "ALREADY APPLIED" if gone and not on else f"not applied ({on} community plugin(s) enabled)"
    if it.kind == "localtrash":
        bad = [v for v in vaults if read_app(v).get("trashOption") != "local"]
        return "ALREADY APPLIED" if not bad else f"not applied ({len(bad)} vault(s) use the system trash)"
    if it.kind == "coreplugins":
        on = [k for v in vaults for k in NET_CORE if read_core(v).get(k) is True]
        return "ALREADY APPLIED" if not on else f"not applied (on: {', '.join(sorted(set(on)))})"
    s = item_settings(it, vaults)
    if not s:
        return "no vault folder known yet"
    return "ALREADY APPLIED" if all(has(kf, x) for x in s) else "not applied"


def read_app(vault: Path):
    try:
        return json.loads((vault / ".obsidian/app.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def read_core(vault: Path):
    try:
        return json.loads((vault / ".obsidian/core-plugins.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


# ------------------------------------------------------------------ undo / apply
def undo_previous(app, st, kf, dry):
    """Undo what an earlier run recorded. Returns number of things undone."""
    n = 0
    for g, k, v, old in st.get("settings", []):
        remove(kf, (g, k, v), old)
        n += 1
    for src, dst in st.get("renames", []):
        s, d = Path(src), Path(dst)
        if d.exists() and not s.exists():
            if not dry:
                d.rename(s)
            n += 1
        elif d.exists():
            print(f"  note: {s.name} was recreated; leaving {d} alone")
    for path, key, old, *_ in st.get("json_edits", []):
        p = Path(path)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not dry:
            if old == ABSENT:
                data.pop(key, None)
            else:
                data[key] = old
            p.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        n += 1
    return n


def apply(app, chosen, vaults, dry):
    st = load_state(app)
    of = overrides_file(app)
    kf = kf_parse(of.read_text(encoding="utf-8")) if of.exists() else {}
    before = kf_dump(kf)
    undo_previous(app, st, kf, dry)

    new = {"settings": [], "renames": [], "json_edits": []}
    for it in chosen:
        if it.kind in ("flatpak", "vaultgrant"):
            for s in item_settings(it, vaults):
                changed, old = add(kf, s)
                if changed:
                    new["settings"].append([*s, old])
                else:
                    print(f"  already set, leaving as is: {s[1]} {s[2]}" if s[0] != BUS else f"  already set: {s[1]}")
        elif it.kind == "plugins":
            for v in vaults:
                src = v / ".obsidian/community-plugins.json"
                if src.exists() and plugins_enabled(v):
                    new["renames"].append([str(src), str(src) + PLUGINS_DISABLED_SUFFIX])
        elif it.kind == "coreplugins":
            for v in vaults:
                for k in NET_CORE:
                    if read_core(v).get(k) is True:
                        new["json_edits"].append([str(v / ".obsidian/core-plugins.json"), k, True, False])
        elif it.kind == "localtrash":
            for v in vaults:
                cur = read_app(v).get("trashOption", ABSENT)
                if cur != "local":
                    new["json_edits"].append([str(v / ".obsidian/app.json"), "trashOption", cur, "local"])

    after = kf_dump(kf)
    if before != after:
        print(f"  overrides: {of}")
        for line in sorted(set(after.splitlines()) - set(before.splitlines())):
            if line.strip():
                print(f"    + {line}")
        for line in sorted(set(before.splitlines()) - set(after.splitlines())):
            if line.strip():
                print(f"    - {line}")
    else:
        print("  overrides: no change")

    if dry:
        for s, d in new["renames"]:
            print(f"  [dry-run] would rename {s} -> {Path(d).name}")
        for p, k, _, val in new["json_edits"]:
            print(f"  [dry-run] would set {k}={json.dumps(val)} in {p}")
        if any(i.kind == "portal" for i in chosen):
            print(f"  [dry-run] would reset {len(portal_grants(app))} file-picker grant(s)")
        return

    # --- write
    b = backup(of)
    if after.strip():
        of.parent.mkdir(parents=True, exist_ok=True)
        of.write_text(after, encoding="utf-8")
    elif of.exists():
        of.unlink()
    if b:
        print(f"  overrides backed up to {b}")
    for s, d in new["renames"]:
        backup(Path(s))
        Path(s).rename(d)
        print(f"  renamed {s} -> {Path(d).name}")
    for p, k, old, val in new["json_edits"]:
        backup(Path(p))
        data = json.loads(Path(p).read_text(encoding="utf-8"))
        data[k] = val
        Path(p).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"  set {k}={json.dumps(val)} in {p}")
    if any(i.kind == "portal" for i in chosen):
        grants = portal_grants(app)
        if grants:
            d = state_dir() / "backups"
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{time.strftime('%Y%m%d-%H%M%S')}__portal-grants.txt").write_text(
                "\n".join(f"{i}\t{p}" for i, p in grants) + "\n", encoding="utf-8")
            sh("flatpak", "permission-reset", app)
            print(f"  cleared {len(grants)} file-picker grant(s) (list saved in {d})")
    save_state(app, {k: v for k, v in new.items() if v} if any(new.values()) else {})

    # --- verify what flatpak actually sees
    eff = kf_parse(sh("flatpak", "info", "--show-permissions", app)[1])
    bad = [s for it in chosen if it.kind in ("flatpak", "vaultgrant") for s in item_settings(it, vaults)
           if not effective_ok(eff, s)]
    if bad:
        print("  WARNING: flatpak's effective permissions don't match for: " +
              ", ".join(f"{s[1]} {s[2]}" for s in bad))
    else:
        print("  verified with `flatpak info --show-permissions`")


def revert(app, dry, force):
    st = load_state(app)
    if not st:
        print("nothing recorded to revert (this script has not changed anything, or it was already reverted)")
        return
    if (st.get("renames") or st.get("json_edits")) and is_running(app) and not (force or dry):
        die("Obsidian is running; close it first (vault files are being restored), or use --force")
    of = overrides_file(app)
    kf = kf_parse(of.read_text(encoding="utf-8")) if of.exists() else {}
    n = undo_previous(app, st, kf, dry)
    if dry:
        print(f"[dry-run] would undo {n} change(s)")
        return
    backup(of)
    if kf_dump(kf).strip():
        of.write_text(kf_dump(kf), encoding="utf-8")
    elif of.exists():
        of.unlink()
    save_state(app, {})
    print(f"undid {n} change(s). Restart Obsidian. (File-picker grants cleared earlier are not restored.)")


# ------------------------------------------------------------------ interaction
def wrap(text, indent="    "):
    return textwrap.fill(text, width=92, initial_indent=indent, subsequent_indent=indent)


def describe(it, vaults):
    if it.kind == "vaultgrant":
        return [f"filesystems += {fs_token(v)}" for v in vaults] or ["(needs a vault folder)"]
    if it.kind == "portal":
        return ["flatpak permission-reset " + APP_ID]
    if it.kind == "plugins":
        return [".obsidian/community-plugins.json -> community-plugins.json" + PLUGINS_DISABLED_SUFFIX]
    if it.kind == "localtrash":
        return ['app.json: trashOption = "local"']
    if it.kind == "coreplugins":
        return [f"core-plugins.json: {k} = false" for k in NET_CORE]
    return [f"[{g}] {k} {'=' if g == BUS else '+='} {v}" for g, k, v in it.settings]


def ask_item(it, idx, total, kf, vaults, app, last_cat):
    if it.cat != last_cat:
        print(f"\n\n=== {it.cat.upper()} " + "=" * max(0, 70 - len(it.cat)))
    print(f"\n[{idx}/{total}] {it.title}")
    print(wrap(it.what))
    print(wrap("Might break: " + it.breaks) if it.breaks else "    Might break: nothing known")
    print(f"    Status: {status(it, kf, vaults, app)}")
    rec = "recommended" if it.default else "optional, off by default"
    prompt = "Y/n" if it.default else "y/N"
    while True:
        try:
            r = input(f"  Apply? [{prompt}] ({rec}; ? = show settings, q = quit) ").strip().lower()
        except EOFError:
            sys.exit("\ninput closed, nothing changed")
        if r == "":
            return it.default
        if r in ("y", "yes"):
            return True
        if r in ("n", "no"):
            return False
        if r == "?":
            for line in describe(it, vaults):
                print(f"      {line}")
        elif r in ("q", "quit"):
            sys.exit("quit, nothing changed")


def audit(app, kf, vaults, portal_vaults):
    ver = next((l.split(":", 1)[1].strip() for l in sh("flatpak", "info", app)[1].splitlines()
                if l.strip().startswith("Version:")), "?")
    print(f"Obsidian Flatpak {ver}{' (running: restart needed after changes)' if is_running(app) else ''}")
    print("Vaults Obsidian knows about:")
    for v in vaults:
        n = len(plugins_enabled(v))
        print(f"  {v}   community plugins enabled: {n}")
    for p in portal_vaults:
        print(f"  {p}   (registered through a file-picker grant; real folder unknown)")
    if not vaults and not portal_vaults:
        print("  none found")
    grants = portal_grants(app)
    print(f"File-picker grants stored: {len(grants)}" + "".join(f"\n  {p}" for _, p in grants))
    print(f"Your current overrides ({overrides_file(app)}):")
    print("  " + (kf_dump(kf).strip().replace("\n", "\n  ") or "none"))


def pick_vaults(found, given, interactive):
    vaults = []
    for p in [*found, *given]:
        p = Path(p).expanduser().resolve()
        if p.is_dir() and p not in vaults:
            vaults.append(p)
    if interactive:
        shown = ", ".join(str(v) for v in vaults) or "none found"
        r = input(f"\nVault folder(s) Obsidian is allowed to use: {shown}\n"
                  f"  Enter = keep these, or type comma-separated paths to use instead: ").strip()
        if r:
            vaults = []
            for x in r.split(","):
                p = Path(x.strip()).expanduser().resolve()
                if not p.is_dir():
                    die(f"not a directory: {p}")
                vaults.append(p)
    return vaults


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--app-id", default=APP_ID, help=f"Flatpak app id (default {APP_ID})")
    ap.add_argument("--vault", action="append", default=[], help="vault folder Obsidian may use (repeatable)")
    ap.add_argument("--yes", action="store_true", help="no questions; apply recommended items")
    ap.add_argument("--include", default="", help="comma-separated optional item ids to add with --yes")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--revert", action="store_true")
    ap.add_argument("--force", action="store_true", help="touch vault files even if Obsidian looks to be running")
    a = ap.parse_args()
    app = a.app_id

    if not installed(app):
        die(f"{app} is not installed as a Flatpak. Only Flatpak installs can be sandboxed; an "
            f"AppImage/.deb runs with all your rights and has nothing to harden here.")

    if a.revert:
        revert(app, a.dry_run, a.force)
        return

    of = overrides_file(app)
    kf = kf_parse(of.read_text(encoding="utf-8")) if of.exists() else {}
    found, portal_vaults = find_vaults(app)
    interactive = not a.yes and not a.list and sys.stdin.isatty()
    if not a.yes and not a.list and not sys.stdin.isatty():
        die("not a terminal: run interactively, or use --yes")

    if os.environ.get("XDG_SESSION_TYPE", "wayland") != "wayland":
        ITEM_BY_ID["no-x11"].breaks = "You are not on a Wayland session, so Obsidian will not start. Skip this."

    if a.list:
        audit(app, kf, found, portal_vaults)
        print("\nItems (id, recommended?):")
        for it in ITEMS:
            print(f"  {it.id:18} {'recommended' if it.default else 'optional   '}  {it.title}")
        return

    print()
    audit(app, kf, found, portal_vaults)
    vaults = pick_vaults(found, a.vault, interactive)

    if a.yes:
        extra = {x for x in a.include.split(",") if x}
        bad = extra - set(ITEM_BY_ID)
        if bad:
            die(f"unknown item id(s): {', '.join(sorted(bad))} (see --list)")
        chosen = [it for it in ITEMS if it.default or it.id in extra]
    else:
        print(textwrap.dedent("""
            Answer each question: Enter takes the default shown in capitals.
            Nothing is changed until the end, and you confirm there."""))
        chosen, last = [], None
        for i, it in enumerate(ITEMS, 1):
            if ask_item(it, i, len(ITEMS), kf, vaults, app, last):
                chosen.append(it)
            last = it.cat

    ids = {i.id for i in chosen}
    if not vaults:
        if ids & {"vault-only"} or "no-home" in ids:
            msg = ("no vault folder is known, so with home blocked Obsidian would have nothing it "
                   "may open. Pass --vault PATH.")
            if a.yes:
                die(msg)
            print(f"\nWARNING: {msg}")
    if "no-home" in ids and "vault-only" not in ids and vaults:
        print("\nNOTE: home is blocked but you did not choose 'allow only your vault folder(s)', "
              "so your vaults won't open.")
    if "no-removable" in ids:
        for v in vaults:
            if str(v).startswith(("/mnt/", "/media/", "/run/media/")):
                print(f"\nNOTE: {v} is on a path you are blocking; it stays allowed only if "
                      f"'allow only your vault folder(s)' is chosen.")

    print(f"\n--- Summary: {len(chosen)} of {len(ITEMS)} items selected ---")
    for it in chosen:
        print(f"  + {it.title}")
    print("Vaults: " + (", ".join(str(v) for v in vaults) or "none"))

    vault_level = any(i.kind in ("plugins", "coreplugins", "localtrash") for i in chosen) or \
        bool(load_state(app).get("renames") or load_state(app).get("json_edits"))
    if vault_level and is_running(app) and not (a.force or a.dry_run):
        die("Obsidian is running and vault files would change. Close it first, or use --force.")
    if not a.yes and not a.dry_run:
        if input("Apply these now? [y/N] ").strip().lower() not in ("y", "yes"):
            sys.exit("cancelled, nothing changed")
    print(f"== {app}")
    apply(app, chosen, vaults, a.dry_run)
    if not a.dry_run:
        print("\nDone. Restart Obsidian for the sandbox changes to take effect. Undo with --revert.")
    print("\n" + MANUAL)


if __name__ == "__main__":
    main()
