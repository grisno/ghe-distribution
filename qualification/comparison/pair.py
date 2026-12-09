"""Immutable selection contract for two independently built Guacamole revisions.

No release authorization is produced here. A valid pair is necessary, not sufficient,
for qualified builds. Actual Git ancestry and job/artifact provenance must be verified
by the subsequent CI integration.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

from ..evidence.integrity import load, require
from ..evidence.policy import PINS
from ..evidence.limits import read_text

COMPONENTS = ("server", "client")
VERSION = "1.6.1"
BASE_BRANCH = "ghe/staging/1.6.1"
TARGET = {"guacamole_version": VERSION, "os": "debian", "os_version": "13",
          "architecture": "amd64"}
SOURCE_KEYS = {"repository", "branch", "commit", "tree"}
PAIR_KEYS = {"schema", "baseline_version", "mode", "target", "build_contract",
             "baseline", "candidate"}
STEPS = ("Install build and test dependencies", "Validate distribution configuration",
         "Resolve source selection", "Build and test guacamole-client",
         "Build and test guacamole-server", "Validate native staged path allowlist")
ENVIRONMENT = {"DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C", "LANG": "C",
               "PERL_HASH_SEED": "0", "PERL_PERTURB_KEYS": "0", "BUILD_CHANNEL": "official"}
FEATURE = re.compile(r"ghe/feature/1\.6\.1/[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\Z")
SHA1 = re.compile(r"[0-9a-f]{40}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def valid_hash(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None and value != "0" * len(value)


def exact(value, keys, label):
    require(type(value) is dict and set(value) == keys, "Invalid " + label + " fields")


def source_fields(value, component):
    exact(value, SOURCE_KEYS, component + " source")
    require(value["repository"] == "grisno/guacamole-" + component, "Unexpected source repository")
    require(type(value["branch"]) is str, "Invalid source branch")
    require(valid_hash(value["commit"], SHA1) and valid_hash(value["tree"], SHA1),
            "Invalid source commit/tree")


def reference_sources(reference):
    exact(reference, {"schema", "version", "upstream_ref", "target", *COMPONENTS},
          "baseline reference")
    require(type(reference["schema"]) is int and reference["schema"] == 1
            and reference["version"] == VERSION and reference["upstream_ref"] == "staging/1.6.1"
            and reference["target"] == TARGET, "Unexpected baseline reference")
    result = {}
    for component in COMPONENTS:
        item = reference[component]
        exact(item, SOURCE_KEYS | {"upstream"}, "baseline component")
        require(item["upstream"] == "apache/guacamole-" + component, "Unexpected upstream")
        selected = {k: item[k] for k in SOURCE_KEYS}
        source_fields(selected, component)
        require(selected["branch"] == BASE_BRANCH
                and (selected["commit"], selected["tree"]) == PINS[component],
                "Unexpected baseline pin")
        result[component] = selected
    return result


def extract_steps(workflow_bytes):
    """Read the exact checked-in YAML; reject duplicate keys and aliases."""
    try:
        import yaml
    except ImportError as exc:
        raise ValueError("PyYAML is required to verify the build workflow") from exc

    class UniqueLoader(yaml.BaseLoader):
        def construct_mapping(self, node, deep=False):
            seen = set()
            for key, _ in node.value:
                require(isinstance(key, yaml.ScalarNode) and key.value not in seen,
                        "Duplicate or non-scalar YAML key")
                seen.add(key.value)
            return super().construct_mapping(node, deep=deep)

    try:
        require(all(getattr(event, "anchor", None) is None
                    and not isinstance(event, yaml.AliasEvent)
                    for event in yaml.parse(workflow_bytes, Loader=UniqueLoader)),
                "YAML anchors/aliases are not allowed in the build contract")
        document = yaml.load(workflow_bytes, Loader=UniqueLoader)
    except yaml.YAMLError as exc:
        raise ValueError("Invalid build workflow YAML") from exc
    require(type(document) is dict and "env" not in document and "defaults" not in document,
            "Unexpected global workflow environment/defaults")
    job = document["jobs"]["build"]
    require(type(job) is dict and "defaults" not in job
            and job["runs-on"] == "ubuntu-latest" and job["container"] == {"image": "debian:13"},
            "Unexpected reference build runtime")
    reference_env = {**ENVIRONMENT, "BUILD_CHANNEL":
                     "${{ github.event_name == 'workflow_dispatch' && inputs.channel || 'official' }}"}
    require(job["env"] == reference_env, "Reference build environment mismatch")
    require(type(job["steps"]) is list, "Invalid reference build step list")
    selected = {}
    for step in job["steps"]:
        require(type(step) is dict, "Invalid reference step")
        name = step.get("name")
        if name not in STEPS:
            continue
        require(name not in selected and set(step) == {"name", "shell", "run"}
                and step["shell"] == "bash" and type(step["run"]) is str,
                "Invalid or duplicate reference build step")
        selected[name] = step["run"]
    require(tuple(selected) == STEPS, "Reference build step order/inventory mismatch")
    return selected


def validate_contract(contract, workflow_bytes):
    exact(contract, {"schema", "runner", "container", "environment",
                     "workflow_sha256", "steps"}, "build contract")
    require(type(contract["schema"]) is int and contract["schema"] == 1,
            "Invalid contract schema")
    require(contract["runner"] == "ubuntu-latest", "Unexpected runner")
    container = contract["container"]
    require(type(container) is str and container.startswith("debian:13@sha256:")
            and valid_hash(container.removeprefix("debian:13@sha256:"), SHA256),
            "Container must be Debian 13 pinned to a digest")
    require(contract["environment"] == ENVIRONMENT, "Unexpected build environment")
    require(valid_hash(contract["workflow_sha256"], SHA256)
            and hashlib.sha256(workflow_bytes).hexdigest() == contract["workflow_sha256"],
            "Build workflow hash mismatch")
    exact(contract["steps"], set(STEPS), "build steps")
    require(all(valid_hash(value, SHA256) for value in contract["steps"].values()),
            "Invalid step hash")
    actual = {name: hashlib.sha256(body.encode("utf-8")).hexdigest()
              for name, body in extract_steps(workflow_bytes).items()}
    require(contract["steps"] == actual, "Build step content hash mismatch")
    return digest(contract)


def validate_pair_fields(pair, baseline, contract_id):
    """Validate descriptor against already verified immutable reference/contract inputs."""
    exact(pair, PAIR_KEYS, "build pair")
    require(type(pair["schema"]) is int and pair["schema"] == 1
            and pair["baseline_version"] == VERSION and pair["target"] == TARGET,
            "Unexpected build pair target")
    require(pair["mode"] in ("self-check", "feature", "patch"), "Invalid pair mode")
    require(valid_hash(pair["build_contract"], SHA256)
            and pair["build_contract"] == contract_id, "Build contract binding mismatch")
    require(pair["baseline"] == baseline, "Baseline differs from immutable reference")
    exact(pair["candidate"], set(COMPONENTS), "candidate")
    changed = []
    for component in COMPONENTS:
        source = pair["candidate"][component]
        source_fields(source, component)
        if source == baseline[component]:
            continue
        require(pair["mode"] != "self-check", "Self-check must use the exact baseline")
        if pair["mode"] == "patch":
            require(source["branch"] == "ghe/patch", "Patch candidate must use ghe/patch")
        else:
            require(FEATURE.fullmatch(source["branch"]) is not None,
                    "Modified component must use a versioned GHE feature branch")
        require(source["commit"] != baseline[component]["commit"]
                and source["tree"] != baseline[component]["tree"],
                "Modified component needs distinct immutable commit and tree")
        changed.append(component)
    require((pair["mode"] == "self-check" and not changed)
            or (pair["mode"] == "feature" and bool(changed))
            or (pair["mode"] == "patch" and len(changed) == len(COMPONENTS)), "Pair mode/source mismatch")
    return changed


def validate_pair(pair, reference, contract, workflow_bytes):
    baseline = reference_sources(reference)
    contract_id = validate_contract(contract, workflow_bytes)
    changed = validate_pair_fields(pair, baseline, contract_id)
    return {"pair_id": digest(pair), "mode": pair["mode"], "changed": changed}


def select_role(pair, reference, contract, workflow_bytes, role):
    result = validate_pair(pair, reference, contract, workflow_bytes)
    return _role_manifest(pair, result["pair_id"], role)


def _role_manifest(pair, pair_id, role):
    """Render a role only after validate_pair has returned its verified pair ID."""
    require(role in ("baseline", "candidate"), "Invalid comparison role")
    require(valid_hash(pair_id, SHA256), "Invalid verified pair ID")
    # The full pair ID prevents ambiguous artifact names. This is a temporary
    # manifest in an isolated work directory, never a production release.
    return {"schema": 1, "product": "Guacamole Hardening Edition",
            "release": "ghe-comparison-" + role + "-" + pair_id,
            "target": dict(pair["target"]),
            **{part: dict(pair[role][part]) for part in COMPONENTS}}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pair", type=Path, required=True)
    p.add_argument("--baseline", type=Path, required=True)
    p.add_argument("--contract", type=Path, required=True)
    p.add_argument("--workflow", type=Path, required=True)
    p.add_argument("--role", choices=("baseline", "candidate"), required=True)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    try:
        pair, reference, contract = (load(path) for path in (a.pair, a.baseline, a.contract))
        require(a.workflow.is_file() and not a.workflow.is_symlink(), "Invalid workflow file")
        data = select_role(pair, reference, contract,
                           read_text(a.workflow, 1024 * 1024).encode("utf-8"), a.role)
        with a.out.open("x", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2, sort_keys=True)
            stream.write("\n")
        return 0
    except (ValueError, KeyError, TypeError, OSError) as exc:
        print(json.dumps({"status": "FAIL", "release": "NOT_QUALIFIED", "reason": str(exc)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
