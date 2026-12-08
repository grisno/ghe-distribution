"""Read-only verification in a separate CI job with its own checkout and run context."""
import argparse
import json
import os
import subprocess
import tarfile
import tempfile
from pathlib import Path

from .collector import ci_context
from .integrity import load, require
from .transport import unpack_verify

NAMES={'evidence.tar.gz','manifest.json','expected-context.json','verification.json'}


def verify_download(repo, source, env):
    require(source.is_dir() and not source.is_symlink(), 'Invalid download directory')
    require({p.name for p in source.iterdir()}==NAMES, 'Incomplete or unexpected download')
    require(all(p.is_file() and not p.is_symlink() and p.stat().st_nlink==1 for p in source.iterdir()), 'Invalid download member')
    expected=ci_context(repo,env)
    require(load(source/'expected-context.json')==expected, 'Downloaded CI context differs from expected checkout/run')
    with tempfile.TemporaryDirectory(prefix='ghe-verify-') as tmp:
        result=unpack_verify(source/'evidence.tar.gz',Path(tmp)/'bundle',source/'manifest.json',expected)
    require(load(source/'verification.json')==result, 'Producer and verifier disagree')
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo',type=Path,required=True); p.add_argument('--source',type=Path,required=True)
    a=p.parse_args()
    try:
        print(json.dumps(verify_download(a.repo.absolute(),a.source.absolute(),os.environ),sort_keys=True)); return 0
    except (ValueError,TypeError,KeyError,OSError,RuntimeError,tarfile.TarError,subprocess.SubprocessError) as exc:
        print(json.dumps({'integrity':'FAIL','release':'NOT_QUALIFIED','reason':str(exc)})); return 1

if __name__=='__main__': raise SystemExit(main())
