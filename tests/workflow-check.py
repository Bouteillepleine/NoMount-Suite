#!/usr/bin/env python3
"""Checks on .github/workflows that nothing else makes before a run goes live.

  - every workflow parses, every action is pinned to a commit and every container to a digest
  - no run: block expands a dispatch input or event field into the script itself
  - every run: block passes shellcheck at warning level, with each ${{ }} replaced by a
    same-length placeholder the way actionlint does it
  - the release gates stay wired: publish reads both smoke verdicts, and neither verdict job
    can be skipped into a green one

Needs PyYAML and shellcheck.  python3 tests/workflow-check.py
"""
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WF = os.path.join(ROOT, ".github", "workflows")
EXPR = re.compile(r"\$\{\{.*?\}\}", re.S)
# Attacker-reachable text: a dispatch or call input, or anything off the event payload.
TAINTED = re.compile(r"\b(inputs\.|github\.event\.|github\.head_ref)")
SHA_PIN = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
# SC1091 not following sources, SC2050/SC2157/SC2194 constant tests on a placeholder,
# SC2154 env: variables, SC2164 cd without || exit, which bash -e (the default) covers.
SC_EXCLUDE = "SC1091,SC2050,SC2154,SC2157,SC2164,SC2194"

problems = []


def bad(msg):
    problems.append(msg)


def load():
    out = {}
    for p in sorted(glob.glob(os.path.join(WF, "*.yml")) + glob.glob(os.path.join(WF, "*.yaml"))):
        name = os.path.basename(p)
        try:
            with open(p, encoding="utf-8") as f:
                out[name] = yaml.safe_load(f)
        except yaml.YAMLError as e:
            bad("%s does not parse: %s" % (name, e))
    return out


def steps(wfs):
    for name, wf in wfs.items():
        for jid, job in (wf.get("jobs") or {}).items():
            for i, st in enumerate(job.get("steps") or []):
                yield name, jid, i, job, st


def pins(wfs):
    for name, wf in wfs.items():
        for jid, job in (wf.get("jobs") or {}).items():
            u = job.get("uses")
            if u and not u.startswith("./"):
                bad("%s %s: reusable workflow %s is not local" % (name, jid, u))
            c = job.get("container")
            img = c.get("image") if isinstance(c, dict) else c
            if img and "@" not in img:
                bad("%s %s: container %s is not pinned by digest" % (name, jid, img))
    for name, jid, i, _job, st in steps(wfs):
        u = st.get("uses")
        if u and not u.startswith("./") and not SHA_PIN.match(u):
            bad("%s %s step %d: %s is not pinned to a commit" % (name, jid, i, u))


def injection(wfs):
    for name, jid, i, _job, st in steps(wfs):
        for m in EXPR.finditer(st.get("run") or ""):
            if TAINTED.search(m.group(0)):
                bad("%s %s step %d (%s): %s expands into the script; pass it through env:"
                    % (name, jid, i, st.get("name", "unnamed"), m.group(0)))


def shellcheck(wfs):
    if not shutil.which("shellcheck"):
        bad("shellcheck is not installed, so no run: block was checked")
        return 0
    work = tempfile.mkdtemp(prefix="wfcheck-")
    files = []
    try:
        for name, jid, i, job, st in steps(wfs):
            if "run" not in st:
                continue
            shell = st.get("shell") or ((job.get("defaults") or {}).get("run") or {}).get("shell") \
                or ((wfs[name].get("defaults") or {}).get("run") or {}).get("shell") or "bash"
            dialect = shell.split()[0]
            if dialect not in ("bash", "sh"):
                continue
            body = EXPR.sub(lambda m: "_" * len(m.group(0)), st["run"])
            fn = os.path.join(work, "%s--%s--%02d.%s" % (name.split(".")[0], jid, i, dialect))
            with open(fn, "w", encoding="utf-8") as f:
                f.write("#!/bin/%s\n%s" % (dialect, body))
            files.append(fn)
        for dialect in ("bash", "sh"):
            group = [f for f in files if f.endswith("." + dialect)]
            if not group:
                continue
            p = subprocess.run(["shellcheck", "-s", dialect, "-S", "warning", "-f", "gcc",
                                "-e", SC_EXCLUDE] + group, capture_output=True, text=True)
            for line in p.stdout.splitlines():
                bad("run: block " + line.replace(work + os.sep, ""))
            if p.returncode not in (0, 1):
                bad("shellcheck exited %d: %s" % (p.returncode, p.stderr.strip()))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return len(files)


def job(wfs, name, jid):
    j = (wfs.get(name, {}).get("jobs") or {}).get(jid)
    if j is None:
        bad("%s has no job %s" % (name, jid))
        return {}
    return j


def run_lines(j):
    return [l.strip() for st in j.get("steps") or [] for l in (st.get("run") or "").splitlines()]


def wiring(wfs):
    build = wfs.get("build.yaml", {})
    on = build.get("on", build.get(True)) or {}
    outs = ((on.get("workflow_call") or {}).get("outputs") or {})
    if (outs.get("lkm_smoke") or {}).get("value") != "${{ jobs.lkm-verdict.outputs.verdict }}":
        bad("build.yaml's workflow_call output lkm_smoke is not jobs.lkm-verdict.outputs.verdict")
    lv = job(wfs, "build.yaml", "lkm-verdict")
    if lv.get("needs") not in ("lkm-smoke", ["lkm-smoke"]) or lv.get("if") != "always()":
        bad("build.yaml lkm-verdict must need lkm-smoke and run if: always(), or a skipped "
            "lkm-smoke reads as no verdict instead of a failed one")
    if not any(l.startswith('[ "$RESULT" = success ]') for l in run_lines(lv)):
        bad("build.yaml lkm-verdict no longer requires lkm-smoke's result to be success")
    ls = job(wfs, "build.yaml", "lkm-smoke")
    if "if" in ls:
        bad("build.yaml lkm-smoke has an if:, so it can be skipped")
    runs = "\n".join(st.get("run") or "" for st in ls.get("steps") or [])
    for want in ("--maps-rw", "--bl 2", "--bl 1 --bl-like", "--bl 1 --bl-hidden --log",
                 "--bl 1 --bl-hidden --pkvm"):
        if want not in runs:
            bad("build.yaml lkm-smoke no longer boots with %s" % want)
    def rows(jid):
        return ((job(wfs, "build.yaml", jid).get("strategy") or {}).get("matrix") or {}).get("include") or []

    def mod(r):
        return r["kmi"] + r.get("gen", "")

    full = {mod(r) for r in rows("lkm-smoke") if not r.get("extra")}
    for m in sorted({mod(r) for r in rows("kmi-modules") if r.get("ship")} ^ full):
        bad("build.yaml: %s is not in both kmi-modules (ship: true) and a full lkm-smoke row" % m)
    ships = len([r for r in rows("kmi-modules") if r.get("ship")])
    with open(os.path.join(ROOT, "scripts", "package.sh"), encoding="utf-8") as f:
        if "NM_LKM_EXPECT:-%d}" % ships not in f.read():
            bad("scripts/package.sh does not expect the %d modules kmi-modules ships" % ships)
        f.seek(0)
        names = re.search(r'^LKM_NAMES="([^"]*)"', f.read(), re.M)
        if not names or set(names.group(1).split()) != {mod(r) for r in rows("kmi-modules") if r.get("ship")}:
            bad("scripts/package.sh LKM_NAMES is not the set of modules kmi-modules ships")

    sm = job(wfs, "hookless-matrix.yml", "smoke")
    if (sm.get("outputs") or {}).get("verdict") != "${{ steps.smoke.outputs.verdict }}":
        bad("hookless-matrix.yml smoke no longer outputs its step's verdict")

    pub = job(wfs, "release.yml", "publish")
    needs = pub.get("needs") or []
    for n in ("build", "engine", "label"):
        if n not in needs:
            bad("release.yml publish does not need %s" % n)
    env = {}
    for st in pub.get("steps") or []:
        env.update(st.get("env") or {})
    if env.get("SMOKE") != "${{ needs.engine.outputs.smoke }}":
        bad("release.yml publish does not read hookless-matrix's smoke verdict as SMOKE")
    if env.get("LKM_SMOKE") != "${{ needs.build.outputs.lkm_smoke }}":
        bad("release.yml publish does not read build.yaml's lkm_smoke verdict as LKM_SMOKE")
    lines = run_lines(pub)
    for want in ('[ "$SMOKE" = passed ] ||', '[ "$LKM_SMOKE" = passed ] ||'):
        if not any(l.startswith(want) for l in lines):
            bad("release.yml publish no longer runs `%s`" % want)

    gate = 'sh scripts/engine-label-gate.sh "$TAG"'
    if gate not in run_lines(job(wfs, "release.yml", "label")):
        bad("release.yml label no longer runs `%s`" % gate)

    for trig in ("push", "pull_request"):
        ign = ((on.get(trig) or {}).get("paths-ignore") or [])
        for f in ("update.json", "update-lkm.json"):
            if f not in ign:
                bad("build.yaml %s paths-ignore lacks %s, so an edit to it alone rebuilds everything"
                    % (trig, f))


def main():
    wfs = load()
    if not wfs:
        bad("no workflows under %s" % WF)
    pins(wfs)
    injection(wfs)
    n = shellcheck(wfs)
    wiring(wfs)
    for p in problems:
        print("FAIL " + p)
    print("%d workflows, %d run: blocks shellchecked, %d problem(s)" % (len(wfs), n, len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
