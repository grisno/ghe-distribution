"""Local tests of the immutable comparison selection contract."""
import builtins
import contextlib
import copy
import hashlib
import io
import json
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml
from qualification.comparison import pair as p

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "qualification/comparison"
BASELINE = ROOT / "qualification/baseline/1.6.1.json"
WORKFLOW = FOLDER / "reference-build.yml.txt"


class PairContractTests(unittest.TestCase):
    def setUp(self):
        self.reference = json.loads(BASELINE.read_text())
        self.contract = json.loads((FOLDER / "build-contract.json").read_text())
        self.pair = json.loads((FOLDER / "pair-self-check.json").read_text())
        self.workflow = WORKFLOW.read_bytes()
        self.baseline = p.reference_sources(self.reference)

    def verify(self, pair=None, reference=None, contract=None, workflow=None):
        return p.validate_pair(self.pair if pair is None else pair,
                               self.reference if reference is None else reference,
                               self.contract if contract is None else contract,
                               self.workflow if workflow is None else workflow)

    def feature(self, *parts):
        pair = copy.deepcopy(self.pair)
        pair["mode"] = "feature"
        for i, part in enumerate(parts):
            pair["candidate"][part].update(
                branch="ghe/feature/1.6.1/secure-credentials",
                commit=f"{i+1:040x}", tree=f"{i+2:040x}")
        return pair

    def test_self_check_and_role_manifests(self):
        result = self.verify()
        self.assertEqual(result["changed"], [])
        self.assertEqual(result["mode"], "self-check")
        self.assertEqual(result["pair_id"], p.digest(self.pair))
        base = p.select_role(self.pair, self.reference, self.contract, self.workflow, "baseline")
        candidate = p.select_role(self.pair, self.reference, self.contract, self.workflow, "candidate")
        self.assertNotEqual(base["release"], candidate["release"])
        self.assertEqual(base["server"], candidate["server"])
        self.assertEqual(base["client"], candidate["client"])
        self.assertEqual(base["target"], self.pair["target"])
        self.assertEqual(base["schema"], 1)
        self.assertTrue(base["release"].startswith("ghe-comparison-baseline-"))
        with self.assertRaisesRegex(ValueError, "role"):
            p.select_role(self.pair, self.reference, self.contract, self.workflow, "release")

    def test_verified_pair_id_rendering(self):
        pair_id=p.digest(self.pair)
        result=p._role_manifest(self.pair,pair_id,"baseline")
        self.assertEqual(result["release"],"ghe-comparison-baseline-"+pair_id)
        with self.assertRaisesRegex(ValueError,"pair ID"):
            p._role_manifest(self.pair,"0"*64,"baseline")
        result["server"]["branch"]="changed"
        self.assertEqual(self.pair["baseline"]["server"]["branch"],p.BASE_BRANCH)

    def test_feature_valid_one_or_both(self):
        for parts in (("server",), ("client",), ("server", "client")):
            with self.subTest(parts=parts):
                pair = self.feature(*parts)
                result = self.verify(pair=pair)
                self.assertEqual(result["changed"], list(parts))
                self.assertNotEqual(result["pair_id"], p.digest(self.pair))
                selected = p.select_role(pair, self.reference, self.contract, self.workflow, "candidate")
                for part in ("server", "client"):
                    self.assertEqual(selected[part], pair["candidate"][part])
        # Exact source equality, not just branch name or commit equality.
        for key in ("commit", "tree"):
            pair = self.feature("server")
            pair["candidate"]["server"][key] = pair["baseline"]["server"][key]
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "distinct immutable"):
                self.verify(pair=pair)

    def test_patch_pair_and_branch_policy(self):
        pair = json.loads((FOLDER / "pair.json").read_text())
        result = self.verify(pair=pair)
        self.assertEqual(result["mode"], "patch")
        self.assertEqual(set(result["changed"]), {"server", "client"})
        for component in ("server", "client"):
            self.assertEqual(pair["candidate"][component]["branch"], "ghe/patch")
        for branch in ("ghe/main", "ghe/feature/1.6.1/other"):
            broken = copy.deepcopy(pair)
            broken["candidate"]["server"]["branch"] = branch
            with self.subTest(branch=branch), self.assertRaisesRegex(ValueError, "Patch candidate"):
                self.verify(pair=broken)
        for parts in (("server",), ("server", "client")):
            broken = copy.deepcopy(pair)
            for part in parts:
                broken["candidate"][part] = copy.deepcopy(broken["baseline"][part])
            with self.subTest(parts=parts), self.assertRaisesRegex(ValueError, "Pair mode/source mismatch"):
                self.verify(pair=broken)
        broken = copy.deepcopy(pair)
        broken["mode"] = "feature"
        with self.assertRaisesRegex(ValueError, "versioned GHE feature"):
            self.verify(pair=broken)

    def test_descriptor_bad_schema_target_contract_and_modes(self):
        variants = [
            ("extra", lambda a: a.update(extra=True)),
            ("schema", lambda a: a.update(schema=True)),
            ("version", lambda a: a.update(baseline_version="1.6.0")),
            ("target", lambda a: a["target"].update(architecture="arm64")),
            ("mode", lambda a: a.update(mode="release")),
            ("contract", lambda a: a.update(build_contract="a"*64)),
            ("zero contract", lambda a: a.update(build_contract="0"*64)),
            ("baseline", lambda a: a["baseline"]["client"].update(tree="f"*40)),
            ("candidate", lambda a: a["candidate"].pop("client")),
            ("feature no change", lambda a: a.update(mode="feature")),
        ]
        for name, mutate in variants:
            pair = copy.deepcopy(self.pair); mutate(pair)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.verify(pair=pair)
        pair = self.feature("server"); pair["mode"] = "self-check"
        with self.assertRaisesRegex(ValueError, "exact baseline"):
            self.verify(pair=pair)

    def test_candidate_bad_source_fields_and_refs(self):
        cases = [
            ("repository", "apache/guacamole-server"),
            ("branch", "ghe/main"),
            ("branch", "ghe/feature/1.6.1/../patch"),
            ("branch", "ghe/feature/1.6.1/feature\n"),
            ("branch", "ghe/feature/1.6.0/feature"),
            ("branch", "ghe/feature/1.6.1/-leading"),
            ("branch", "ghe/feature/1.6.1/"+"a"*65),
            ("branch", ["ghe/feature/1.6.1/a"]),
            ("commit", "0"*40),
            ("commit", "F"*40),
            ("commit", "deadbeef"),
            ("commit", True),
            ("tree", "g"*40),
        ]
        for key, value in cases:
            pair = self.feature("server"); pair["candidate"]["server"][key] = value
            with self.subTest(key=key,value=repr(value)), self.assertRaises(ValueError):
                self.verify(pair=pair)
        pair = self.feature("server"); pair["candidate"]["server"]["unexpected"] = True
        with self.assertRaisesRegex(ValueError, "fields"):
            self.verify(pair=pair)

    def test_invalid_baseline_reference(self):
        variants = [
            lambda a:a.update(schema=True),
            lambda a:a.update(version="1.6.0"),
            lambda a:a.update(upstream_ref="patch"),
            lambda a:a["target"].update(os="ubuntu"),
            lambda a:a["server"].update(upstream="other/guacamole-server"),
            lambda a:a["client"].update(branch="ghe/main"),
            lambda a:a["server"].update(commit="f"*40),
            lambda a:a["client"].pop("upstream"),
        ]
        for mutate in variants:
            base=copy.deepcopy(self.reference);mutate(base)
            with self.assertRaises(ValueError):
                self.verify(reference=base)

    def test_invalid_build_contract(self):
        cases=[
            lambda a:a.update(schema=True),
            lambda a:a.update(runner="self-hosted"),
            lambda a:a.update(container="debian:13"),
            lambda a:a.update(container="debian:13@sha256:"+"0"*64),
            lambda a:a["environment"].update(LC_ALL="C.UTF-8"),
            lambda a:a.update(workflow_sha256="b"*64),
            lambda a:a["steps"].pop(p.STEPS[0]),
            lambda a:a["steps"].update({p.STEPS[0]:"0"*64}),
            lambda a:a["steps"].update({p.STEPS[0]:"f"*64}),
        ]
        for mutate in cases:
            contract=copy.deepcopy(self.contract);mutate(contract)
            # Even a recomputed pair binding must not admit an invalid contract.
            pair=copy.deepcopy(self.pair);pair["build_contract"]=p.digest(contract)
            with self.assertRaises(ValueError):
                self.verify(pair=pair,contract=contract)
        with self.assertRaisesRegex(ValueError, "workflow hash"):
            self.verify(workflow=self.workflow+b"\n")
        # Contract and workflow bytes change in coordination, but step hash stays old.
        changed=self.workflow.replace(b"apt-get update -qq",b"apt-get update")
        contract=copy.deepcopy(self.contract)
        contract["workflow_sha256"]=hashlib.sha256(changed).hexdigest()
        with self.assertRaisesRegex(ValueError, "step content"):
            self.verify(contract=contract,workflow=changed)

    def test_workflow_structure_negative(self):
        document = yaml.load(self.workflow, Loader=yaml.BaseLoader)
        mutations=[
            lambda a:a.update(env={"X":"1"}),
            lambda a:a["jobs"]["build"].update({"runs-on":"self-hosted"}),
            lambda a:a["jobs"]["build"]["container"].update(options="--privileged"),
            lambda a:a["jobs"]["build"]["env"].update(LC_ALL="en_US"),
            lambda a:a["jobs"]["build"].update(steps="not-a-list"),
            lambda a:a["jobs"]["build"]["steps"].insert(0,"not-a-step"),
            lambda a:a["jobs"]["build"]["steps"].insert(0,copy.deepcopy(a["jobs"]["build"]["steps"][0])),
            lambda a:a["jobs"]["build"]["steps"][0].update({"continue-on-error":"true"}),
            lambda a:a["jobs"]["build"]["steps"].pop(0),
        ]
        for mutate in mutations:
            doc=copy.deepcopy(document);mutate(doc)
            data=yaml.safe_dump(doc,sort_keys=False).encode()
            with self.assertRaises(ValueError):
                p.extract_steps(data)
        for data in (b"jobs: [",b"jobs: {}\njobs: {}",b"x: &a foo\ny: *a\n",b"? [a,b]\n: c",b"null"):
            with self.subTest(data=data),self.assertRaises((ValueError,TypeError)):
                p.extract_steps(data)

    def test_missing_yaml_dependency(self):
        real=builtins.__import__
        def block(name,*args,**kw):
            if name=="yaml":
                raise ImportError("fixture")
            return real(name,*args,**kw)
        with patch.object(builtins,"__import__",side_effect=block), \
             self.assertRaisesRegex(ValueError,"PyYAML"):
            p.extract_steps(self.workflow)

    def test_cli_exclusive_and_errors(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);out=root/"manifest.json"
            args=["pair.py","--pair",str(FOLDER/"pair.json"),"--baseline",str(BASELINE),
                  "--contract",str(FOLDER/"build-contract.json"),"--workflow",str(WORKFLOW),
                  "--role","candidate","--out",str(out)]
            with patch.object(sys,"argv",args),contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(p.main(),0)
                data=out.read_bytes()
                self.assertEqual(p.main(),1)
                self.assertEqual(out.read_bytes(),data)
            out.unlink()
            with patch.object(sys,"argv",args),self.assertRaises(SystemExit) as exit:
                runpy.run_module("qualification.comparison.pair",run_name="__main__")
            self.assertEqual(exit.exception.code,0)
            out.unlink()
            symlink=root/"linked.yml";symlink.symlink_to(WORKFLOW)
            args[args.index("--workflow")+1]=str(symlink)
            with patch.object(sys,"argv",args),contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(p.main(),1)
                self.assertEqual(json.loads(stdout.getvalue())["release"],"NOT_QUALIFIED")
            self.assertFalse(out.exists())

    def test_canonical_json_digest_order(self):
        self.assertEqual(p.digest({"b":2,"a":1}),p.digest({"a":1,"b":2}))
        with self.assertRaises(ValueError):
            p.canonical({"bad":float("nan")})


if __name__=="__main__":
    unittest.main()
