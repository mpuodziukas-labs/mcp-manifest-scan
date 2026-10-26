"""Mutation check: remove each defense in a scratch copy, the matching tests must go RED.
A control copy must pass first. A mutant that hangs past TIMEOUT counts as killed.
Usage: python3 mutants.py [repo_dir]   (default: the directory holding this file)"""
import pathlib, shutil, subprocess, sys, tempfile
ROOT = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent
TIMEOUT = 30
P = "tests/test_proof.py"
S = "mcp_scan.py"
# (name, file, text to remove, text to put in, test file that must fail)
MUTANTS = [
    ("exec: a shell wrapper start is not flagged", S, '        if _cmd(s) in SHELLS and any(a in ("-c", "/c", "-Command") for a in _args(s)):', "        if False:", P),
    ("fs: a filesystem root argument is accepted", S, "            if a.lower() in ROOTS:", "            if False:", P),
    ("fs: a path parameter without a pattern is accepted", S, 'and not any(k in ps for k in ("pattern", "enum", "const")):', "and False:", P),
    ("secret: a literal secret in env is accepted", S, "            if _literal(v) and (SECRET_KEY.search(k) or SECRET_VAL.search(v)):", "            if False:", P),
    ("secret: a literal secret in args is accepted", S, "            if (m and _literal(val)) or SECRET_VAL.search(x):", "            if False:", P),
    ("hidden: invisible unicode in a description is accepted", S, '                if any(unicodedata.category(c) == "Cf" for c in x):', "                if False:", P),
    ("hidden: an instruction aimed at the model is accepted", S, "                elif any(p.search(x) for p in HIDDEN):", "                elif False:", P),
    ("shadow: a tool name served twice is accepted", S, '            if k in seen and seen[k] != s["name"]:', "            if False:", P),
    ("broad: a dangerous tool with open properties is accepted", S, 'is True and _tokens(t["name"]) & RISKY:', "is True and False:", P),
    ("unpinned: a package without a version is accepted", S, '            if spec and not spec.startswith((".", "/")) and not _pinned(spec, sep):', "            if False:", P),
    ("unpinned: only npx is checked", S, 'if c in ("npx", "bunx", "pnpx", "uvx"):', 'if c in ("npx",):', P),
    ("exit: a HIGH finding exits 0", S, '    return 1 if any(f["sev"] == HIGH for f in findings) else 0', "    return 0", P),
    ("exit: an unreadable file exits 0", S, "            rc = 2\n            continue", "            rc = 0\n            continue", P),
    ("input: an empty directory is accepted", S, "            if not found:", "            if False:", P),
    ("input: no arguments exits 0", S, '        print("usage: mcp_scan.py PATH [PATH...]", file=sys.stderr)\n        return 2', '        print("usage: mcp_scan.py PATH [PATH...]", file=sys.stderr)\n        return 0', P),
]


def pytest_rc(tree, test):
    try:
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", test],
                           cwd=tree, capture_output=True, timeout=TIMEOUT,
                           env={"PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin"})
    except subprocess.TimeoutExpired:
        return 124                                      # a mutant that hangs the tests is caught
    return r.returncode


def fresh(tmp, name):
    dst = pathlib.Path(tmp) / name
    shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    return dst


def main():
    killed = 0
    tests = sorted({m[4] for m in MUTANTS})
    with tempfile.TemporaryDirectory() as tmp:
        for t in tests:
            if pytest_rc(fresh(tmp, "control-" + pathlib.Path(t).stem), t) != 0:
                print(f"control FAIL {t}"); return 1
        print(f"control {len(tests)}/{len(tests)} test files pass unmodified")
        for i, (name, f, old, new, test) in enumerate(MUTANTS):
            tree = fresh(tmp, f"m{i}")
            src = (tree / f).read_text()
            if src.count(old) != 1:
                print(f"mutant {name}: pattern matched {src.count(old)} times, want 1"); return 1
            (tree / f).write_text(src.replace(old, new))
            red = pytest_rc(tree, test) != 0
            killed += red
            print(f"{'RED ' if red else 'LIVE'} {name}")
    print(f"mutants killed {killed}/{len(MUTANTS)}")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
