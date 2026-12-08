"""Bounded, non-executing comparison of public Java binary API surfaces.

This parses class metadata (not bytecode) and reports signature changes. It is
not a claim of source compatibility, behavioural equivalence or complete ABI.
"""
import io
import json
import stat
import zipfile
from ..evidence.integrity import canonical_path, require

MAX_CLASS = 16 * 1024**2
MAX_ARCHIVE = 512 * 1024**2
MAX_TOTAL = 2 * 1024**3
MAX_ENTRIES = 50_000
MAX_API_BYTES = 64 * 1024**2
MAX_NESTING = 2
PUBLIC_PROTECTED = 0x0005


class Reader:
    def __init__(self, data):
        self.data = memoryview(data)
        self.pos = 0

    def take(self, n):
        require(n >= 0 and self.pos+n <= len(self.data), 'Truncated class file')
        start = self.pos
        self.pos += n
        return self.data[start:self.pos]

    def integer(self, n):
        return int.from_bytes(self.take(n), 'big')

    def u1(self): return self.integer(1)
    def u2(self): return self.integer(2)
    def u4(self): return self.integer(4)


def class_api(data):
    require(len(data) <= MAX_CLASS, 'Class file too large')
    r = Reader(data)
    require(r.u4() == 0xCAFEBABE, 'Invalid class magic')
    minor, major = r.u2(), r.u2()
    require(45 <= major <= 100, 'Unsupported class version')
    count = r.u2()
    require(count >= 1, 'Invalid constant pool size')
    cp = [None] * count
    i = 1
    while i < count:
        tag = r.u1()
        if tag == 1:
            # Classfile strings use modified UTF-8. Preserve exact bytes as hex
            # rather than normalizing malformed or nonstandard identifiers.
            cp[i] = (tag, bytes(r.take(r.u2())).hex())
        elif tag in (3, 4):
            cp[i] = (tag, bytes(r.take(4)).hex())
        elif tag in (5, 6):
            cp[i] = (tag, bytes(r.take(8)).hex())
            require(i+1 < count, 'Missing wide constant slot')
            i += 1
        elif tag in (7, 8, 16, 19, 20): cp[i] = (tag, r.u2())
        elif tag in (9, 10, 11, 12, 17, 18): cp[i] = (tag, r.u2(), r.u2())
        elif tag == 15: cp[i] = (tag, r.u1(), r.u2())
        else: raise ValueError('Unknown constant pool tag')
        i += 1

    def entry(index, tag):
        require(0 < index < len(cp) and cp[index] is not None and cp[index][0] == tag,
                'Invalid constant reference')
        return cp[index][1]

    def utf(index): return entry(index, 1)
    def cls(index): return utf(entry(index, 7))

    def attributes(reader):
        result = {}
        for _ in range(reader.u2()):
            name = utf(reader.u2())
            value = Reader(reader.take(reader.u4()))
            if name in ('Signature'.encode().hex(), 'Exceptions'.encode().hex(), 'ConstantValue'.encode().hex()):
                require(name not in result, 'Duplicate API attribute')
                if name == 'Signature'.encode().hex(): result[name] = utf(value.u2())
                elif name == 'Exceptions'.encode().hex(): result[name] = sorted(cls(value.u2()) for _ in range(value.u2()))
                else:
                    idx = value.u2()
                    require(0 < idx < len(cp) and cp[idx] is not None and cp[idx][0] in (3,4,5,6,8), 'Invalid ConstantValue')
                    result[name] = [cp[idx][0], utf(cp[idx][1]) if cp[idx][0] == 8 else cp[idx][1]]
                require(value.pos == len(value.data), 'Invalid API attribute length')
        return result

    flags = r.u2()
    name = cls(r.u2())
    super_index = r.u2()
    parent = cls(super_index) if super_index else None
    interfaces = sorted(cls(r.u2()) for _ in range(r.u2()))

    def members():
        result = {}
        seen = set()
        for _ in range(r.u2()):
            access, member, descriptor = r.u2(), utf(r.u2()), utf(r.u2())
            key = member + ':' + descriptor
            require(key not in seen, 'Duplicate member signature')
            seen.add(key)
            attrs = attributes(r)
            if access & PUBLIC_PROTECTED:
                result[key] = {'flags': access, 'attributes': attrs}
        return result

    fields, methods = members(), members()
    attrs = attributes(r)
    require(r.pos == len(r.data), 'Trailing classfile bytes')
    return {'version': [major, minor], 'flags': flags, 'name': name,
            'parent': parent, 'interfaces': interfaces, 'fields': fields,
            'methods': methods, 'attributes': attrs}


def archive_api(path, include_nested=None):
    """Scan an archive with bounded nesting and an optional nested-JAR policy."""
    result = {}
    entries = total = api_bytes = 0

    def visit(archive, prefix='', depth=0):
        nonlocal entries, total, api_bytes
        seen = set()
        for member in archive.infolist():
            name = member.filename.rstrip('/') if member.is_dir() else member.filename
            canonical_path(name)
            require('!' not in name, 'Ambiguous nested archive path')
            require(name not in seen and not member.flag_bits & 1 and not stat.S_ISLNK(member.external_attr >> 16), 'Duplicate/encrypted/linked Java member')
            seen.add(name)
            entries += 1
            total += member.file_size
            require(entries <= MAX_ENTRIES and total <= MAX_TOTAL, 'Java scan budget exceeded')
            if member.is_dir(): continue
            if name.endswith('.class'):
                require(member.file_size <= MAX_CLASS, 'Oversized class')
                api = class_api(archive.read(member))
                api_bytes += len(prefix)+len(name)+len(json.dumps(api,sort_keys=True,separators=(',',':')))
                require(api_bytes<=MAX_API_BYTES, 'Java API inventory budget exceeded')
                result[prefix+name] = api
            elif name.endswith('.jar'):
                if include_nested is not None and not include_nested(name):
                    continue
                require(depth < MAX_NESTING and member.file_size <= MAX_ARCHIVE, 'Unsupported nested Java archive')
                with zipfile.ZipFile(io.BytesIO(archive.read(member))) as nested:
                    visit(nested, prefix+name+'!/', depth+1)
    with zipfile.ZipFile(path) as archive:
        visit(archive)
    return result


def regressions(old, new):
    """Reject removals and changed binary contracts; report additions separately."""
    changes = []
    additions = []
    for key in sorted(old.keys()-new.keys()): changes.append({'class': key, 'removed': True})
    for key in sorted(new.keys()-old.keys()): additions.append({'class': key, 'added': True})
    for key in sorted(old.keys() & new.keys()):
        a, b = old[key], new[key]
        for field in ('version','flags','name','parent','interfaces','attributes'):
            if a[field] != b[field]: changes.append({'class':key,'field':field})
        for field in ('fields','methods'):
            for member, value in a[field].items():
                if b[field].get(member) != value:
                    changes.append({'class':key,'member':member,'kind':field})
            for member in sorted(b[field].keys()-a[field].keys()):
                additions.append({'class':key,'member':member,'kind':field})
    return changes, additions
