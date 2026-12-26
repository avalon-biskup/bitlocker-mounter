#!/usr/bin/env python3
# BitLocker Mounter. Copyright (C) 2026 avalon-biskup
# SPDX-License-Identifier: GPL-2.0-or-later
"""Languages of BitLocker Mounter. Each one is a single text file: languages/<code>.strings

  ./language.py add pl       start a new language: creates languages/pl.strings, ready to fill in
  ./language.py check [pl]   list missing texts and mistakes
  ./language.py install pl [app]   put a language into an app that is already built, without Xcode

Codes are the ones macOS uses: pl, nl, sv, ko, pt-PT, zh-Hant... ./build.sh includes every language found here."""
import glob, json, os, plistlib, re, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DIR = os.path.join(HERE, "languages")
FORM = re.compile(r"^(.*)#(zero|one|two|few|many|other)$", re.S)
PLURALS = {"one few many other": "ru uk be pl cs sk lt", "zero one two few many other": "ar cy", "one two other": "he iw", "one two few other": "sl",
           "one few other": "ro hr sr bs", "zero one other": "lv", "other": "ja zh ko th vi id ms lo my"}
def forms(code): return next((f.split() for f, l in PLURALS.items() if re.split("[-_]", code)[0] in l.split()), ["one", "other"])
def path(code): return os.path.join(DIR, code + ".strings")
def codes(): return sorted(os.path.basename(f)[:-8] for f in glob.glob(DIR + "/*.strings"))
def esc(s): return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

def read(code):
    r = subprocess.run(["plutil", "-convert", "xml1", "-o", "-", path(code)], capture_output=True)
    if r.returncode: sys.exit(f"languages/{code}.strings can't be read. Look for a missing quote or semicolon.\n" + (r.stdout + r.stderr).decode().strip())
    d = plistlib.loads(r.stdout) if r.stdout.strip() else {}
    return {k: v for k, v in d.items() if v}          # an empty text means "not translated yet": the app shows it in English

def values(s):
    """The values a text shows, by position: %@ and %lld must stay, in the same order or numbered (%2$@)."""
    out, n = {}, 0
    for pos, kind in re.findall(r"%(?:(\d+)\$)?(@|lld)", s.replace("%%", "")):
        if not pos: n += 1
        out[int(pos or n)] = kind
    return out

def check(code, ref):
    """(missing texts, mistakes) of a language."""
    have, bad = read(code), []
    base = {m[1] for k in ref if (m := FORM.match(k))}
    want = [k for k in ref if not FORM.match(k)] + [f"{b}#{f}" for b in sorted(base) for f in forms(code)]
    for k, v in have.items():
        m = FORM.match(k); src = m[1] if m else k
        if (src not in base) if m else (k not in ref): bad.append(f"not a text of the app: {k}"); continue
        a, b = values(src), values(v)
        # A plural form may leave its number out ("one file"), nothing else may be missing
        if any(a.get(p) != t for p, t in b.items()) or any(p not in b and not (m and t == "lld") for p, t in a.items()): bad.append(f"%@ or %lld doesn't match: {k}\n      {v}")
        elif re.search(r"%(?!(\d+\$)?(@|lld)|%)", v) and not re.search(r"%(?!(\d+\$)?(@|lld)|%)", src): bad.append(f"stray % sign: {k}\n      {v}")
        if sorted(re.findall(r"\$\{\w+\}|\]\(.*?\)", v)) != sorted(re.findall(r"\$\{\w+\}|\]\(.*?\)", src)): bad.append(f"${{...}} or link changed: {k}\n      {v}")
    return [k for k in want if k not in have], bad

def compile(code, resources, ref):
    """Writes the language into an app's Resources folder, in the form macOS expects."""
    have, texts, plurals, info, phrases = read(code), {}, {}, {}, {}
    for k, v in {**{k: v for k, v in ref.items() if FORM.match(k)}, **have}.items():
        if m := FORM.match(k):
            if k in have or not any(h.startswith(m[1] + "#") for h in have): plurals.setdefault(m[1], {})[m[2]] = v
        elif k.startswith("NS"): info[k] = v
        elif "${applicationName}" in k: phrases[k] = v
        else: texts[k] = v
    table = {}
    for k, f in plurals.items():
        n = next(p for p, t in values(k).items() if t == "lld")
        def numbered(s):
            i = iter(range(1, 99)); return re.sub(r"%(@|lld)", lambda m: f"%{next(i)}${m[1]}", s) if not re.search(r"%\d+\$", s) else s
        f.setdefault("other", list(f.values())[-1])
        table[k] = {"NSStringLocalizedFormatKey": f"%{n}$#@n@", "n": {"NSStringFormatSpecTypeKey": "NSStringPluralRuleType", "NSStringFormatValueTypeKey": "lld", **{a: numbered(b) for a, b in f.items()}}}
    out = os.path.join(resources, code + ".lproj"); shutil.rmtree(out, ignore_errors=True); os.makedirs(out)
    for name, d in (("Localizable.strings", texts), ("Localizable.stringsdict", table), ("InfoPlist.strings", info), ("AppShortcuts.strings", phrases)):
        if d: plistlib.dump(d, open(os.path.join(out, name), "wb"))

def vocabulary(code, keys):
    """How macOS itself translates the words that also appear in this app."""
    apple = {"zh-Hans": "zh_CN", "zh-Hant": "zh_TW", "nb": "no"}.get(code, code.replace("-", "_")); words = {k.lower(): k for k in keys if len(k) < 40 and "%" not in k}; found = {}
    for place in ("CoreServices/Finder.app", "CoreServices/SystemUIServer.app", "Frameworks/AppKit.framework", "Frameworks/SecurityInterface.framework", "PrivateFrameworks/StorageKit.framework", "ExtensionKit/Extensions", "SystemProfiler",
                  "PrivateFrameworks/SPSupport.framework", "../Applications/Utilities/Disk Utility.app", "../Applications/Passwords.app", "../Applications/System Settings.app"):
        for f in glob.glob(f"/System/Library/{place}/**/*.loctable", recursive=True):
            try: d = plistlib.load(open(f, "rb"))
            except Exception: continue
            there = d.get(apple) or {}
            for k, v in (d.get("en") or {}).items():
                t = there.get(k)
                if isinstance(v, str) and isinstance(t, str) and v.lower() in words: c = found.setdefault(words[v.lower()], {}); c[t] = c.get(t, 0) + 1
    return {k: sorted(c, key=c.get, reverse=True)[:3] for k, c in found.items()}

def add(code):
    if not re.fullmatch(r"[a-z]{2,3}(-[A-Z][A-Za-z]{1,3})?", code): sys.exit(f"“{code}” isn't a language code. Examples: pl, nl, ko, pt-PT, zh-Hant.")
    if os.path.exists(path(code)): sys.exit(f"languages/{code}.strings already exists.")
    ref = read("en"); print("Looking up the words macOS uses…"); mac = vocabulary(code, ref)
    out = [f"/* {code}: translate the text on the right of each =. Leave it empty to keep it in English.",
           "   Keep %@, %lld and ${...}: the app puts names and numbers there. To change their order, number them: %2$@ ... %1$lld",
           "   “macOS:” shows how macOS translates that word. It can have several meanings, so check that it fits.",
           f"   Then: ./language.py check {code}   and   ./build.sh   (or ./language.py install {code}) */", ""]
    done = set()
    for k, v in ref.items():
        if m := FORM.match(k):
            if m[1] in done: continue
            done.add(m[1]); out += [f"/* Depends on the number: {', '.join(forms(code))} */"] + [f'"{esc(m[1])}#{f}" = "";' for f in forms(code)]
        else:
            if k in mac: out.append("/* macOS: " + " / ".join(mac[k]).replace("*/", "") + " */")
            if k != v: out.append("/* English: " + v + " */")
            out.append(f'"{esc(k)}" = "{esc(k) if not re.search("[A-Za-z]{2}", re.sub("%lld", "", k)) else ""}";')
    open(path(code), "w").write("\n".join(out) + "\n")
    print(f"Created languages/{code}.strings: {len(ref)} texts, {len(mac)} with the words macOS uses.")

def report(which, ref):
    broken = False
    for c in which:
        missing, bad = check(c, ref); broken |= bool(bad)
        print(f"{c}: " + ("complete" if not missing else f"{len(missing)} texts not translated (shown in English)") + (f", {len(bad)} mistakes" if bad else ""))
        if len(which) == 1: print("".join(f"  {k}\n" for k in missing[:40]), end="")
        print("".join(f"  {b}\n" for b in bad), end="")
    return not broken

def build(resources, stringsdata):
    ref = read("en"); keys = {i["key"] for f in glob.glob(stringsdata + "/*.stringsdata") for items in json.load(open(f)).get("tables", {}).values() for i in items if i["key"]}
    known = set(ref) | {m[1] for k in ref if (m := FORM.match(k))}
    if new := sorted(keys - known): print("New texts to add to languages/en.strings:" + "".join("\n  " + k for k in new))
    ok = report([c for c in codes() if c != "en"], ref)
    if not ok: sys.exit("Correct the mistakes above first: they could crash the app.")
    for c in codes(): compile(c, resources, ref)
    print(f"{len(ref)} texts, {len(codes())} languages")

def install(code, app):
    ref = read("en"); app = os.path.abspath(app)
    if not os.path.exists(path(code)): sys.exit(f"languages/{code}.strings doesn't exist. Start it with: ./language.py add {code}")
    if not report([code], ref): sys.exit("Correct the mistakes above first.")
    if not os.path.exists(app + "/Contents/MacOS/BitLockerMounter"): sys.exit(f"BitLocker Mounter isn't at {app}. Add its path at the end of the command.")
    if app + "/Contents/" in subprocess.run(["ps", "-axo", "comm"], capture_output=True, text=True).stdout: sys.exit("Eject your drives and quit BitLocker Mounter first.")
    if "Developer ID" in subprocess.run(["codesign", "-dvv", app], capture_output=True, text=True).stderr: sys.exit("This copy has a Developer ID signature, which adding a language would break. Use ./build.sh instead.")
    # Work on a copy, so that the app is never left half changed
    with tempfile.TemporaryDirectory(dir=os.path.dirname(app)) as t:
        new, old = t + "/new.app", t + "/old.app"
        subprocess.run(["ditto", app, new], check=True); compile(code, new + "/Contents/Resources", ref)
        subprocess.run(["codesign", "-f", "-o", "runtime", "-s", "-", new], check=True, capture_output=True); subprocess.run(["codesign", "--verify", "--deep", "--strict", new], check=True)
        os.rename(app, old)
        try: os.rename(new, app)
        except OSError: os.rename(old, app); raise
    print(f"Installed {code} in {app}")

a = sys.argv[1:]
if a[:1] == ["add"] and len(a) == 2: add(a[1])
elif a[:1] == ["check"] and len(a) <= 2:
    if a[1:] and not os.path.exists(path(a[1])): sys.exit(f"languages/{a[1]}.strings doesn't exist.")
    sys.exit(0 if report(a[1:] or [c for c in codes() if c != "en"], read("en")) else 1)
elif a[:1] == ["install"] and len(a) in (2, 3): install(a[1], a[2] if len(a) == 3 else os.path.expanduser("~/Applications/BitLocker Mounter.app"))
elif a[:1] == ["build"] and len(a) == 3: build(a[1], a[2])
else: print(__doc__); sys.exit(1 if a else 0)
