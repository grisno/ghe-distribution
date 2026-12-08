"""Lossless tar transport for a sealed, quiescent evidence tree."""
import hashlib
import os
import shutil
import tarfile
from pathlib import Path

from .integrity import canonical_path, load, require, verify

from .limits import MAX_ENTRIES, MAX_BYTES


def pack(root, archive, manifest, expected, *, verify_fn=verify):
    require(not archive.resolve().is_relative_to(root.resolve()), 'Archive must be external')
    verify_fn(root, manifest, expected)
    items = load(manifest)['items']
    require(len(items) <= MAX_ENTRIES and sum(m.get('bytes', 0) for m in items.values()) <= MAX_BYTES, 'Bundle too large')
    # No recursive add: only recorded paths are included. UID/GID are transport-neutral.
    def normalize(member):
        member.uid = member.gid = 0
        member.uname = member.gname = ''
        member.mtime = 0
        return member
    with archive.open('xb') as stream, tarfile.open(fileobj=stream, mode='w:gz', format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(items):
            tar.add(root/path, arcname=path, recursive=False, filter=normalize)
    verify_fn(root, manifest, expected)


def unpack_verify(archive, dest, manifest, expected, *, verify_fn=verify):
    """Never extract unknown paths, hardlinks, special files, or symlink parents."""
    require(not dest.exists() and not dest.is_symlink(), 'Extraction destination must not exist')
    require(archive.is_file() and not archive.is_symlink() and archive.stat().st_nlink==1, "Invalid archive file")
    require(0 < archive.stat().st_size <= MAX_BYTES + 128*1024**2, "Invalid archive size")
    with archive.open("rb") as stream:
        archive_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    archive_size = archive.stat().st_size
    data = load(manifest)
    require(data.get('schema') == 1 and data.get('context') == expected, 'Unexpected archive manifest/context')
    items = data['items']
    require(type(items) is dict and 0 < len(items) <= MAX_ENTRIES, 'Invalid archive inventory')
    total = 0
    for name,item in items.items():
        canonical_path(name)
        require(type(item) is dict and type(item.get('mode')) is int and 0 <= item['mode'] <= 0o777, 'Invalid archive mode')
        typ = item.get('type')
        require(typ in ('file','directory','symlink'), 'Invalid archive type')
        if typ == 'file':
            require(type(item.get('bytes')) is int and 0 <= item['bytes'] <= MAX_BYTES, 'Invalid archive size')
            total += item['bytes']
        for parent in Path(name).parents:
            if str(parent) != '.':
                require(items.get(parent.as_posix(),{}).get('type')=='directory', 'Non-directory or missing parent')
    require(total <= MAX_BYTES, 'Archive too large')
    # Extract regular files before symlinks. All parent paths are real directories.
    dest.mkdir(mode=0o700)
    seen=set()
    try:
        for name,item in sorted(items.items(), key=lambda x:(x[0].count('/'),x[0])):
            if item['type']=='directory': (dest/name).mkdir(mode=0o700)
        with tarfile.open(archive, mode='r|gz') as tar:
            for member in tar:
                name=canonical_path(member.name)
                require(name in items and name not in seen, 'Unknown or duplicate tar member: '+name)
                seen.add(name)
                item=items[name]
                require(member.mode == item['mode'], 'Tar mode mismatch: '+name)
                require(not member.issparse(), 'Sparse tar member')
                if item['type']=='directory':
                    require(member.isdir() and member.size==0, 'Tar directory mismatch')
                elif item['type']=='symlink':
                    require(member.issym() and member.size==0 and member.linkname==item['target'], 'Tar link mismatch')
                    # No link created until every member is checked.
                else:
                    require(member.type in (tarfile.REGTYPE,tarfile.AREGTYPE) and member.size==item['bytes'], 'Tar regular file mismatch')
                    source=tar.extractfile(member)
                    require(source is not None, 'Missing tar data')
                    with source, (dest/name).open('xb') as out:
                        shutil.copyfileobj(source,out,1024*1024)
                    (dest/name).chmod(item['mode'])
        require(seen == set(items), 'Incomplete tar inventory')
        for name,item in items.items():
            if item['type']=='symlink':
                target=item['target']
                require(isinstance(target,str) and target and not os.path.isabs(target), 'Invalid tar link')
                (dest/name).symlink_to(target)
        for name,item in sorted(items.items(),key=lambda x:-x[0].count('/')):
            if item['type']=='directory': (dest/name).chmod(item['mode'])
        result = verify_fn(dest,manifest,expected)
        return {**result, "archive_sha256":archive_digest, "archive_bytes":archive_size}
    except BaseException:
        # The private extraction tree is disposable; never follow its links.
        for parent,dirs,_ in os.walk(dest,followlinks=False):
            Path(parent).chmod(0o700)
            for d in dirs:
                path=Path(parent)/d
                if not path.is_symlink(): path.chmod(0o700)
        shutil.rmtree(dest)
        raise
