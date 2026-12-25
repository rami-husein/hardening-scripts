#!/usr/bin/env python3
"""Interactive Firefox privacy/security hardening.

Walks you through each setting: what it does, what it might break, and whether
it is already applied. Your answers are written as a managed block in each
chosen profile's user.js. No root needed. Nothing is changed until you confirm.

  harden-firefox.py                  interactive (the normal way)
  harden-firefox.py --dry-run        ask the questions, write nothing
  harden-firefox.py --yes            no questions: apply only the recommended (safe) items
  harden-firefox.py --yes --include resist-fingerprinting,doh
                                     ... plus specific optional items by id
  harden-firefox.py --list           show profiles and item ids
  harden-firefox.py --revert         remove everything this script added (Firefox closed)
  harden-firefox.py --profile PATH   target one profile dir instead of auto-detecting

Re-running is safe: the block is replaced with your new answers. Restart Firefox
afterwards. Backups are saved as <file>.bak-YYYYmmdd-HHMMSS.
"""
import argparse
import configparser
import json
import os
import re
import shutil
import sys
import textwrap
import time
from dataclasses import dataclass
from pathlib import Path

BEGIN = "// >>> firefox-hardening (managed block, do not edit) >>>"
END = "// <<< firefox-hardening <<<"


@dataclass
class Item:
    id: str
    cat: str
    title: str
    what: str
    breaks: str  # "" = nothing known
    default: bool  # recommended?
    prefs: list  # [(name, value)]


I = Item
ITEMS = [
    # ---------------------------------------------------------------- Telemetry
    I("telemetry", "Telemetry and data collection", "Turn off telemetry and data reporting",
      "Stops Firefox sending usage, performance and health data to Mozilla.",
      "", True, [
          ("datareporting.policy.dataSubmissionEnabled", False),
          ("datareporting.healthreport.uploadEnabled", False),
          ("datareporting.usage.uploadEnabled", False),
          ("toolkit.telemetry.enabled", False),
          ("toolkit.telemetry.unified", False),
          ("toolkit.telemetry.archive.enabled", False),
          ("toolkit.telemetry.newProfilePing.enabled", False),
          ("toolkit.telemetry.shutdownPingSender.enabled", False),
          ("toolkit.telemetry.updatePing.enabled", False),
          ("toolkit.telemetry.bhrPing.enabled", False),
          ("toolkit.telemetry.firstShutdownPing.enabled", False),
          ("browser.newtabpage.activity-stream.telemetry", False),
      ]),
    I("studies", "Telemetry and data collection", "Turn off Shield studies and remote experiments",
      "Mozilla can otherwise silently switch features on or off in your browser as an experiment.",
      "", True, [
          ("app.shield.optoutstudies.enabled", False),
          ("app.normandy.enabled", False),
          ("app.normandy.api_url", ""),
      ]),
    I("crash-reports", "Telemetry and data collection", "Don't send crash reports",
      "Crash reports can contain URLs and page content snippets.",
      "Mozilla gets less data to fix crashes.", True, [
          ("browser.tabs.crashReporting.sendReport", False),
          ("browser.crashReports.unsubmittedCheck.autoSubmit2", False),
          ("breakpad.reportURL", ""),
      ]),

    # ---------------------------------------------------------------- Sponsored
    I("sponsored-newtab", "Sponsored content and suggestions", "Remove sponsored tiles and stories from the new tab page",
      "Hides sponsored shortcuts and Pocket-style recommended stories.",
      "", True, [
          ("browser.newtabpage.activity-stream.showSponsored", False),
          ("browser.newtabpage.activity-stream.showSponsoredTopSites", False),
          ("browser.newtabpage.activity-stream.showSponsoredCheckboxes", False),
          ("browser.newtabpage.activity-stream.feeds.section.topstories", False),
      ]),
    I("urlbar-suggest", "Sponsored content and suggestions", "Remove sponsored/Firefox Suggest results from the address bar",
      "Firefox Suggest sends what you type to Mozilla and its ad partners to show sponsored results.",
      "", True, [
          ("browser.urlbar.suggest.quicksuggest.sponsored", False),
          ("browser.urlbar.suggest.quicksuggest.nonsponsored", False),
      ]),
    I("search-suggest", "Sponsored content and suggestions", "Stop sending your keystrokes to the search engine",
      "By default every character you type in the address bar is sent to your search engine for autocomplete.",
      "You lose search-engine autocomplete suggestions as you type (history and bookmarks still work).", True, [
          ("browser.search.suggest.enabled", False),
          ("browser.urlbar.suggest.searches", False),
      ]),
    I("speculative", "Sponsored content and suggestions", "Stop connecting to sites before you click",
      "Firefox pre-connects to pages it guesses you'll visit, which tells those sites and your network about it.",
      "Pages may load a fraction slower.", True, [
          ("browser.urlbar.speculativeConnect.enabled", False),
          ("network.prefetch-next", False),
          ("network.dns.disablePrefetch", True),
          ("network.http.speculative-parallel-limit", 0),
      ]),
    I("recommendations", "Sponsored content and suggestions", "Turn off add-on and Mozilla promotions",
      "Removes personalised add-on recommendations, the 'More from Mozilla' pane and UI tours.",
      "", True, [
          ("browser.discovery.enabled", False),
          ("extensions.getAddons.showPane", False),
          ("extensions.htmlaboutaddons.recommendations.enabled", False),
          ("browser.preferences.moreFromMozilla", False),
          ("browser.uitour.enabled", False),
      ]),
    I("ai", "Sponsored content and suggestions", "Turn off built-in AI features",
      "Disables the AI chatbot sidebar, AI tab grouping and link previews, which send page content to AI services.",
      "You lose those AI conveniences.", True, [
          ("browser.ml.chat.enabled", False),
          ("browser.ml.chat.menu", False),
          ("browser.ml.chat.sidebar", False),
          ("browser.tabs.groups.smart.enabled", False),
          ("browser.ml.linkPreview.enabled", False),
      ]),

    # ---------------------------------------------------------------- Tracking
    I("strict-etp", "Tracking protection", "Strict tracking protection + Total Cookie Protection",
      "Blocks known trackers, cryptominers and fingerprinting scripts, and gives every site its own separate cookie jar so trackers can't follow you across sites.",
      "Occasionally breaks embedded content: some social-media widgets, comment systems, or 'log in with X' on third-party sites. You can turn protection off per site from the shield icon.",
      True, [
          ("browser.contentblocking.category", "strict"),
          ("network.cookie.cookieBehavior", 5),
          ("privacy.trackingprotection.enabled", True),
          ("privacy.trackingprotection.socialtracking.enabled", True),
          ("privacy.trackingprotection.cryptomining.enabled", True),
          ("privacy.trackingprotection.fingerprinting.enabled", True),
      ]),
    I("fpp", "Tracking protection", "Fingerprinting protection (light)",
      "Makes known fingerprinting techniques return fake or generic values, without the heavy side effects of Resist Fingerprinting (next section).",
      "Rarely, a site that relies on canvas or hardware details misbehaves.", True, [
          ("privacy.fingerprintingProtection", True),
      ]),
    I("query-strip", "Tracking protection", "Strip tracking parameters from URLs",
      "Removes things like fbclid and gclid from links before loading.",
      "A few links that need those params (rare) may not work as expected.", True, [
          ("privacy.query_stripping.enabled", True),
          ("privacy.query_stripping.enabled.pbmode", True),
      ]),
    I("gpc", "Tracking protection", "Send Global Privacy Control signal",
      "Tells sites you don't consent to your data being sold or shared. Legally binding in some regions (e.g. California).",
      "", True, [
          ("privacy.globalprivacycontrol.enabled", True),
      ]),
    I("referrer", "Tracking protection", "Trim referrer to origin on cross-site requests",
      "When you click a link, the next site normally learns the full URL you came from; this sends only the domain.",
      "A few sites that check the full referrer (some download hosts) may refuse.", True, [
          ("network.http.referer.XOriginTrimmingPolicy", 2),
      ]),
    I("containers", "Tracking protection", "Enable Containers",
      "Lets you open tabs in separate color-coded identities (work, banking, shopping) with isolated cookies.",
      "", True, [
          ("privacy.userContext.enabled", True),
      ]),
    I("resist-fingerprinting", "Tracking protection (aggressive)", "Resist Fingerprinting (full)",
      "Tor-Browser-style protection: spoofs timezone to UTC, rounds timers, fakes screen size, reports a generic OS and forces a light theme so your browser looks like everyone else's.",
      "Can break sites: wrong times shown, no dark mode, canvas/image sites asking permission, some games and web apps misbehave, meeting schedulers show UTC. Overlaps with the light fingerprinting item above.",
      False, [
          ("privacy.resistFingerprinting", True),
      ]),
    I("letterboxing", "Tracking protection (aggressive)", "Letterboxing (grey margins around pages)",
      "Rounds the page size to common values so your exact window size can't be used to identify you.",
      "Visible grey borders around every page. Mostly useful together with Resist Fingerprinting.", False, [
          ("privacy.resistFingerprinting.letterboxing", True),
      ]),

    # ---------------------------------------------------------------- Network / TLS
    I("webrtc-ip", "Network and encryption", "Limit WebRTC IP address leaks",
      "WebRTC (video calls) can reveal your local/real IP to sites, even behind a VPN. This limits it to the default route.",
      "Rarely affects peer-to-peer calls or screen sharing on odd network setups.", True, [
          ("media.peerconnection.ice.default_address_only", True),
      ]),
    I("punycode", "Network and encryption", "Show look-alike (IDN) domains in raw form",
      "Displays domains using lookalike characters as xn-- text so 'apple.com' with a Cyrillic 'a' can't fool you.",
      "Legitimate non-Latin domains show in raw xn-- form.", True, [
          ("network.IDN_show_punycode", True),
      ]),
    I("https-only", "Network and encryption", "HTTPS-only mode",
      "Upgrades every connection to HTTPS and warns you before loading any site that only offers plain HTTP.",
      "You get a warning page on HTTP-only sites (old sites, some local devices and routers) and have to click through.",
      True, [
          ("dom.security.https_only_mode", True),
          ("dom.security.https_only_mode_ever_enabled", True),
      ]),
    I("tls", "Network and encryption", "Stricter TLS",
      "Requires secure renegotiation, disables 0-RTT early data (replayable), and enforces CRLite certificate-revocation checks.",
      "Very old servers that don't support secure renegotiation fail to load.", True, [
          ("security.ssl.require_safe_negotiation", True),
          ("security.tls.enable_0rtt_data", False),
          ("security.pki.crlite_mode", 2),
          ("security.insecure_connection_text.enabled", True),
      ]),
    I("doh", "Network and encryption", "Encrypt DNS (DNS-over-HTTPS) via Quad9",
      "Hides which sites you visit from your ISP/network by sending DNS lookups encrypted to Quad9 (Swiss non-profit, blocks malware domains, doesn't log IPs). Falls back to normal DNS if it fails.",
      "Moves DNS trust from your ISP to Quad9. Can bypass local/corporate/Pi-hole DNS filtering and break internal hostnames.",
      False, [
          ("network.trr.mode", 2),
          ("network.trr.uri", "https://dns.quad9.net/dns-query"),
      ]),
    I("captive-portal", "Network and encryption", "Stop automatic connectivity / captive-portal checks",
      "Firefox regularly contacts Mozilla servers to detect Wi-Fi login pages.",
      "Hotel/cafe Wi-Fi login pages are no longer detected automatically; you must open a plain-HTTP site to trigger them.",
      False, [
          ("network.captive-portal-service.enabled", False),
          ("network.connectivity-service.enabled", False),
      ]),

    # ---------------------------------------------------------------- Content
    I("pdf-js", "Web content and permissions", "Block JavaScript inside PDFs",
      "PDFs opened in Firefox can run scripts; this turns that off.",
      "Interactive PDF forms with calculations or validation stop working.", True, [
          ("pdfjs.enableScripting", False),
      ]),
    I("safebrowsing-dl", "Web content and permissions", "Don't send download details to Google",
      "Safe Browsing stays on (local lists), but Firefox won't ask Google about the files you download.",
      "Less protection against a brand-new malicious download that isn't on the local lists.", True, [
          ("browser.safebrowsing.downloads.remote.enabled", False),
      ]),
    I("block-notifications", "Web content and permissions", "Block website notification and push prompts",
      "Sites can no longer ask to send you notifications; the endless prompts disappear.",
      "No web notifications at all (chat, mail or calendar web apps won't ping you) unless you allow a site by hand in its page info.",
      True, [
          ("permissions.default.desktop-notification", 2),
          ("dom.push.enabled", False),
      ]),
    I("block-location", "Web content and permissions", "Block website location prompts",
      "Sites can no longer ask for your location.",
      "Maps and 'find stores near me' sites can't use location; you'd allow a site by hand in its page info.",
      False, [
          ("permissions.default.geo", 2),
      ]),
    I("webgl", "Web content and permissions (aggressive)", "Disable WebGL",
      "WebGL exposes your GPU model and is a strong fingerprint and exploit surface.",
      "Breaks 3D, maps (some), browser games and some web apps.", False, [
          ("webgl.disabled", True),
      ]),
    I("webrtc-off", "Web content and permissions (aggressive)", "Disable WebRTC completely",
      "Removes the WebRTC IP-leak vector entirely.",
      "Breaks video calls in the browser (Meet, Zoom web, Discord web, Jitsi), and some file-sharing sites.",
      False, [
          ("media.peerconnection.enabled", False),
      ]),
    I("drm", "Web content and permissions (aggressive)", "Disable DRM (Widevine / EME)",
      "Stops Firefox downloading and running Google's closed-source DRM module.",
      "Netflix, Disney+, Prime Video and other protected streaming stops working.", False, [
          ("media.eme.enabled", False),
          ("media.gmp-widevinecdm.enabled", False),
      ]),

    # ---------------------------------------------------------------- Data on disk
    I("passwords", "Passwords, autofill and local data", "Turn off Firefox's password manager and autofill",
      "Stops Firefox saving logins, address and credit-card data. Choose this if you use a dedicated password manager (e.g. Proton Pass).",
      "No more 'save password?' prompts or Firefox autofill; saved logins are not deleted but stop being offered.",
      False, [
          ("signon.rememberSignons", False),
          ("signon.autofillForms", False),
          ("signon.generation.enabled", False),
          ("signon.management.page.breach-alerts.enabled", False),
          ("extensions.formautofill.addresses.enabled", False),
          ("extensions.formautofill.creditCards.enabled", False),
          ("browser.formfill.enable", False),
      ]),
    I("clear-on-exit", "Passwords, autofill and local data", "Clear cookies, cache and form data when Firefox closes",
      "Leaves no browsing traces on disk between sessions.",
      "You'll be logged out of every site each time you quit Firefox (unless you whitelist sites in Settings > Privacy).",
      False, [
          ("privacy.sanitize.sanitizeOnShutdown", True),
          ("privacy.clearOnShutdown_v2.cookiesAndStorage", True),
          ("privacy.clearOnShutdown_v2.cache", True),
          ("privacy.clearOnShutdown_v2.formdata", True),
      ]),
]

ITEM_BY_ID = {i.id: i for i in ITEMS}
ALL_NAMES = {n for it in ITEMS for n, _ in it.prefs}


# ------------------------------------------------------------------ profiles
def firefox_roots():
    h = Path.home()
    roots = [
        h / ".mozilla/firefox",
        h / ".config/mozilla/firefox",
        h / "snap/firefox/common/.mozilla/firefox",
        h / ".var/app/org.mozilla.firefox/.mozilla/firefox",
        h / ".var/app/org.mozilla.firefox/config/mozilla/firefox",
        h / "Library/Application Support/Firefox",
    ]
    if os.environ.get("APPDATA"):
        roots.append(Path(os.environ["APPDATA"]) / "Mozilla/Firefox")
    return [r for r in roots if (r / "profiles.ini").is_file()]


def find_profiles():
    """Return list of (profile_path, name, is_default)."""
    out, seen = [], set()
    for root in firefox_roots():
        cp = configparser.RawConfigParser()
        cp.optionxform = str
        cp.read(root / "profiles.ini", encoding="utf-8")
        defaults = {cp.get(s, "Default") for s in cp.sections()
                    if s.startswith("Install") and cp.has_option(s, "Default")}
        for s in cp.sections():
            if not s.startswith("Profile") or not cp.has_option(s, "Path"):
                continue
            p = cp.get(s, "Path")
            path = (root / p) if cp.get(s, "IsRelative", fallback="1") == "1" else Path(p)
            if not path.is_dir() or path in seen:
                continue
            seen.add(path)
            is_def = p in defaults or (not defaults and cp.get(s, "Default", fallback="0") == "1")
            out.append((path, cp.get(s, "Name", fallback=p), is_def))
    return out


def running(profile: Path):
    return os.path.lexists(profile / "lock")


# ------------------------------------------------------------------ file helpers
def fmt(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    return json.dumps(v)


def backup(path: Path):
    if path.exists():
        dst = path.with_name(f"{path.name}.bak-{time.strftime('%Y%m%d-%H%M%S')}")
        shutil.copy2(path, dst)
        return dst


BLOCK_RE = re.compile(re.escape(BEGIN) + r".*?" + re.escape(END) + r"\n?", re.S)
PREF_RE = re.compile(r'user_pref\("([^"]+)",\s*(.*)\);')


def read_prefs(profile: Path):
    cur = {}
    for fn in ("prefs.js", "user.js"):
        f = profile / fn
        if f.exists():
            for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
                m = PREF_RE.match(line)
                if m:
                    try:
                        cur[m.group(1)] = json.loads(m.group(2).split(" //")[0])
                    except ValueError:
                        pass
    return cur


def same(a, b):
    return type(a) is type(b) and a == b


def applied(item, cur):
    return all(n in cur and same(cur[n], v) for n, v in item.prefs)


def render_block(items):
    lines = [BEGIN, f"// generated {time.strftime('%Y-%m-%d')}; re-run harden-firefox.py to change"]
    for it in items:
        lines.append(f"\n// --- {it.title}")
        for n, v in it.prefs:
            lines.append(f"user_pref({json.dumps(n)}, {fmt(v)});")
    lines.append(END)
    return "\n".join(lines) + "\n"


def drop_from_prefs_js(profile: Path, names, dry, other_user_js=""):
    pj = profile / "prefs.js"
    if not pj.exists() or not names:
        return 0
    keep, dropped = [], 0
    for line in pj.read_text(encoding="utf-8").splitlines():
        m = PREF_RE.match(line)
        if m and m.group(1) in names and f'"{m.group(1)}"' not in other_user_js:
            dropped += 1
            continue
        keep.append(line)
    if dropped and not dry:
        backup(pj)
        pj.write_text("\n".join(keep) + "\n", encoding="utf-8")
    return dropped


def apply(profile: Path, items, dry):
    uj = profile / "user.js"
    old = uj.read_text(encoding="utf-8") if uj.exists() else ""
    m = BLOCK_RE.search(old)
    old_names = {x.group(1) for x in PREF_RE.finditer(m.group(0))} if m else set()
    base = BLOCK_RE.sub("", old).rstrip("\n")
    new_names = {n for it in items for n, _ in it.prefs}
    new = (base + "\n\n" if base else "") + (render_block(items) if items else "")
    if dry:
        print(f"  [dry-run] would write {uj} ({len(new_names)} prefs)")
    else:
        b = backup(uj)
        if items or base:
            uj.write_text(new, encoding="utf-8")
        elif uj.exists():
            uj.unlink()
        print(f"  wrote {uj} ({len(new_names)} prefs)" + (f", backup {b.name}" if b else ""))
    # prefs from an earlier run that you've now declined are still saved in prefs.js
    stale = old_names - new_names
    if stale:
        if running(profile):
            print(f"  note: {len(stale)} pref(s) you previously applied but now declined are still set in prefs.js.\n"
                  f"        Close Firefox and re-run to fully remove them.")
        else:
            n = drop_from_prefs_js(profile, stale, dry, base)
            print(f"  {'[dry-run] would drop' if dry else 'dropped'} {n} previously-applied pref(s) from prefs.js")


def revert(profile: Path, dry, force):
    if running(profile) and not force:
        print(f"  SKIP: Firefox is running (close it, or use --force)")
        return
    uj = profile / "user.js"
    other = ""
    if uj.exists():
        txt = uj.read_text(encoding="utf-8")
        if BEGIN in txt:
            other = BLOCK_RE.sub("", txt)
            rest = other.strip("\n")
            if dry:
                print(f"  [dry-run] would remove block from {uj}")
            else:
                backup(uj)
                uj.write_text(rest + "\n", encoding="utf-8") if rest else uj.unlink()
                print(f"  removed block from {uj}")
        else:
            other = txt
    n = drop_from_prefs_js(profile, ALL_NAMES, dry, other)
    if n:
        print(f"  {'[dry-run] would drop' if dry else 'dropped'} {n} pref line(s) from prefs.js")


# ------------------------------------------------------------------ interaction
def wrap(text, indent="    "):
    return textwrap.fill(text, width=92, initial_indent=indent, subsequent_indent=indent)


def ask_item(it, idx, total, cur, last_cat):
    if it.cat != last_cat:
        print(f"\n\n=== {it.cat.upper()} " + "=" * max(0, 70 - len(it.cat)))
    print(f"\n[{idx}/{total}] {it.title}")
    print(wrap(it.what))
    print(wrap("Might break: " + it.breaks) if it.breaks else "    Might break: nothing known")
    state = "ALREADY APPLIED" if applied(it, cur) else "not applied"
    print(f"    Status: {state}")
    rec = "recommended" if it.default else "optional, off by default"
    prompt = "Y/n" if it.default else "y/N"
    while True:
        try:
            r = input(f"  Apply? [{prompt}] ({rec}; ? = show settings, q = quit) ").strip().lower()
        except EOFError:
            sys.exit("\ninput closed, nothing written")
        if r == "":
            return it.default
        if r in ("y", "yes"):
            return True
        if r in ("n", "no"):
            return False
        if r == "?":
            for n, v in it.prefs:
                print(f"      {n} = {fmt(v)}")
        elif r in ("q", "quit"):
            sys.exit("quit, nothing written")


def choose_profiles(profiles):
    if len(profiles) == 1:
        return profiles
    print("\nFirefox profiles found:")
    for i, (path, name, d) in enumerate(profiles, 1):
        print(f"  {i}. {name}{'  (default, in use)' if d else ''}  {path}")
    dflt = [str(i) for i, p in enumerate(profiles, 1) if p[2]] or ["1"]
    r = input(f"Which profile(s)? e.g. 1,2 or 'all' [{','.join(dflt)}]: ").strip().lower() or ",".join(dflt)
    if r == "all":
        return profiles
    try:
        return [profiles[int(x) - 1] for x in r.split(",")]
    except (ValueError, IndexError):
        sys.exit("invalid choice")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", type=Path, help="profile directory to harden")
    ap.add_argument("--yes", action="store_true", help="no questions; apply recommended items")
    ap.add_argument("--include", default="", help="comma-separated optional item ids to add with --yes")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--revert", action="store_true")
    ap.add_argument("--force", action="store_true", help="revert even if Firefox looks to be running")
    a = ap.parse_args()

    if a.profile:
        if not a.profile.is_dir():
            sys.exit(f"not a directory: {a.profile}")
        profiles = [(a.profile, a.profile.name, True)]
    else:
        profiles = find_profiles()
    if not profiles:
        sys.exit("no Firefox profiles found (try --profile PATH)")

    if a.list:
        print("Profiles:")
        for path, name, d in profiles:
            print(f"  {'*' if d else ' '} {name}: {path}")
        print("\nItems (id, recommended?):")
        for it in ITEMS:
            print(f"  {it.id:22} {'recommended' if it.default else 'optional   '}  {it.title}")
        return

    if a.revert:
        for path, name, _ in (profiles if a.profile else choose_profiles(profiles) if sys.stdin.isatty() else profiles):
            print(f"== {name} ({path})")
            revert(path, a.dry_run, a.force)
        return

    if a.yes:
        extra = {x for x in a.include.split(",") if x}
        bad = extra - set(ITEM_BY_ID)
        if bad:
            sys.exit(f"unknown item id(s): {', '.join(sorted(bad))} (see --list)")
        chosen = [it for it in ITEMS if it.default or it.id in extra]
        targets = [p for p in profiles if p[2]] or profiles[:1] if not a.profile else profiles
    else:
        if not sys.stdin.isatty():
            sys.exit("not a terminal: run interactively, or use --yes")
        targets = choose_profiles(profiles)
        cur = read_prefs(targets[0][0])
        print(textwrap.dedent("""
            Answer each question: Enter takes the default shown in capitals.
            Nothing is written until the end, and you confirm there."""))
        chosen, last = [], None
        for i, it in enumerate(ITEMS, 1):
            if ask_item(it, i, len(ITEMS), cur, last):
                chosen.append(it)
            last = it.cat

    print(f"\n--- Summary: {len(chosen)} of {len(ITEMS)} items selected ---")
    for it in chosen:
        print(f"  + {it.title}")
    print("Profiles: " + ", ".join(f"{n}" for _, n, _ in targets))
    if not a.yes and not a.dry_run:
        if input("Write these now? [y/N] ").strip().lower() not in ("y", "yes"):
            sys.exit("cancelled, nothing written")
    for path, name, _ in targets:
        print(f"== {name} ({path})")
        apply(path, chosen, a.dry_run)
    if not a.dry_run:
        print("\nDone. Restart Firefox, then open about:config to confirm values. Undo with --revert.")


if __name__ == "__main__":
    main()
