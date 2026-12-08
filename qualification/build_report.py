#!/usr/bin/env python3
"""Qualification evidence for the pinned baseline build, not a release approval."""
import argparse
import hashlib
import json
import os
import pwd
import re
import subprocess
from pathlib import Path

from evidence.limits import MAX_BYTES, MAX_JSON_BYTES, read_text

ROOT = Path(__file__).resolve().parent
IMPLEMENTED = ("QUAL-001", "QUAL-002", "QUAL-003")
ALL = tuple("QUAL-%03d" % n for n in range(1, 15))

def load(path):
    return json.loads(read_text(path, MAX_JSON_BYTES))

def require(ok, message):
    if not ok:
        raise ValueError(message)

def evidence(path, root):
    require(path.is_file() and not path.is_symlink(), "Missing or nonregular evidence: " + str(path))
    size = path.stat().st_size
    require(0 < size <= MAX_BYTES, "Empty or oversized evidence: " + str(path))
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"path": str(path.relative_to(root)), "bytes": size,
            "sha256": digest}

def git(path, *args):
    # The client build runs as the workspace owner. Inspect its checkout
    # under that same UID instead of disabling Git's ownership protection.
    require(path.is_dir() and not path.is_symlink(), "Invalid checkout: " + str(path))
    path = path.resolve()
    metadata = path / ".git"
    require(metadata.is_dir() and not metadata.is_symlink(), "Invalid Git metadata: " + str(path))
    uid = path.stat().st_uid
    require(metadata.stat().st_uid == uid, "Checkout and .git owner mismatch: " + str(path))
    command = ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", str(path), *args]
    if uid != os.geteuid():
        require(os.geteuid() == 0, "Cannot inspect checkout as its owner: " + str(path))
        command = ["runuser", "-u", pwd.getpwuid(uid).pw_name, "--", *command]
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.check_output(command, text=True, timeout=30, env=env,
                                   stderr=subprocess.STDOUT).strip()

def source_identity(work, reference):
    manifest = load(work / "effective-manifest.json")
    require(manifest["target"] == reference["target"], "Target mismatch")
    found = {}
    for component in ("server", "client"):
        expected = reference[component]
        declared = manifest[component]
        fields = ("repository", "branch", "commit", "tree")
        require(all(declared[k] == expected[k] for k in fields),
                component + ": manifest differs from reference")
        path = work / "sources" / component
        require(git(path, "rev-parse", "HEAD") == expected["commit"],
                component + ": checkout commit mismatch")
        require(git(path, "rev-parse", "HEAD^{tree}") == expected["tree"],
                component + ": checkout tree mismatch")
        require(git(path, "status", "--porcelain", "--untracked-files=no") == "",
                component + ": tracked files changed")
        found[component] = {k: expected[k] for k in fields}
    return {"sources": found, "evidence": [evidence(work / "effective-manifest.json", work)]}

def build_validation(work):
    names = ("autoreconf.log", "configure.log", "make.log", "make-install-stage.log",
             "maven-client-build.log")
    refs = [evidence(work / "evidence" / n, work) for n in names]
    for path in ("stage-native/usr/local/sbin/guacd", "stage-client/guacamole.war"):
        refs.append(evidence(work / path, work))
    maven = read_text(work / "evidence/maven-client-build.log", errors="replace")
    maven = re.sub(r"\x1b\[[0-9;]*m", "", maven)
    require("BUILD SUCCESS" in maven, "Maven success marker missing")
    return {"evidence": refs, "scope": "Successful preceding CI build/stage steps and expected outputs"}

def native_tests(work):
    source = work / "sources/server"
    suites = sorted(source.rglob("*.trs"))
    require(bool(suites), "No native test results")
    refs = [evidence(work / "evidence/make-check.log", work)]
    count = 0
    for suite in suites:
        refs.append(evidence(suite, work))
        refs.append(evidence(suite.with_suffix(".log"), work))
        data = read_text(suite)
        results = re.findall(r"^:test-result:\s+(\S+)[ \t]*$", data, re.M)
        overall = re.findall(r"^:global-test-result:\s+(\S+)[ \t]*$", data, re.M)
        require(bool(results) and all(r == "PASS" for r in results)
                and overall == ["PASS"], "Native test not PASS: " + str(suite))
        count += len(results)
    return {"evidence": refs, "suites": len(suites), "cases": count}

def evaluate(results, required):
    require(bool(required) and len(set(required)) == len(required)
            and all(k in ALL for k in required), "Invalid required controls")
    return "PASS" if all(results.get(k, {}).get("status") == "PASS"
                         and results[k].get("evidence") for k in required) else "NOT_QUALIFIED"

def report(work):
    reference = load(ROOT / "baseline" / "1.6.1.json")
    policy = load(ROOT / "policies" / "controls.json")
    require(tuple(c["id"] for c in policy["controls"]) == ALL, "Invalid control catalog")
    required = policy["profiles"]["baseline_l1"]["required"]
    require(tuple(required) == IMPLEMENTED, "Unexpected L1 scope")
    results = {k: {"status": "PENDING", "evidence": []} for k in ALL}
    for control, check in zip(IMPLEMENTED, (lambda: source_identity(work, reference),
                                          lambda: build_validation(work),
                                          lambda: native_tests(work))):
        try:
            results[control] = {"status": "PASS", **check()}
        except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
            results[control] = {"status": "FAIL", "reason": str(exc), "evidence": []}
    return {"schema": 1, "profile": "baseline_l1", "baseline": reference["version"],
            "status": evaluate(results, required),
            "release_status": "NOT_QUALIFIED",
            "results": results}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = report(args.work.resolve())
    with args.out.open("x", encoding="utf-8") as output:
        json.dump(result, output, indent=2, sort_keys=True)
        output.write("\n")
    for control in IMPLEMENTED:
        item = result["results"][control]
        print(control + ": " + item["status"])
        if item["status"] == "FAIL":
            print("  " + item.get("reason", "No reason recorded"))
    print("Baseline L1:", result["status"], "| Release:", result["release_status"])
    return 0 if result["status"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
