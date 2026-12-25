# Firefox hardening

Interactive script that walks through ~32 privacy and security settings. For each it shows what it does, what it might break, and whether it's already applied. Answers are written as a managed block in the chosen profile's `user.js`.

Python 3 standard library only, no root. Profile detection covers Linux (native, Snap, Flatpak), macOS and Windows. Only tested on Linux (Fedora, Firefox 162).

```
python3 harden-firefox.py                 # interactive
python3 harden-firefox.py --dry-run       # ask, write nothing
python3 harden-firefox.py --yes           # recommended items only, no questions
python3 harden-firefox.py --yes --include resist-fingerprinting,doh
python3 harden-firefox.py --list          # profiles and item ids
python3 harden-firefox.py --revert        # remove everything it added (close Firefox)
python3 harden-firefox.py --profile PATH  # target one profile
```

Restart Firefox afterwards and check `about:config`.

- **Recommended (default yes):** telemetry, studies, sponsored content, AI features, strict tracking protection, HTTPS-only, stricter TLS and similar.
- **Optional (default no):** Resist Fingerprinting, letterboxing, DNS-over-HTTPS, disabling Firefox's password manager, clear on exit, WebGL/WebRTC/DRM off, location block, captive-portal check off.

Pref names were checked against Firefox 162; ones missing from that build were removed. Prefs get renamed or retired between versions, so re-verify after major upgrades.
