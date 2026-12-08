"""Pinned baseline evidence policy. This is not a vulnerability or release assessment."""
import re

if __package__:
    from .limits import read_text
else:
    from limits import read_text

# Confirmed against the pinned baseline and libtool installation log of run 47717631011.
PINS = {
    'server': ('59fa92bfc8bd6df4f0392fe99dfc78b0a0457cc7', 'd2d9ae6db2e56f927614d3f6b5a3c158d354cb1b'),
    'client': ('84a1acea9f99f849d7e6ad95a3218d385b36c55a', '68e05aa1e0665b89045e0fc2f3960c1ae5162409'),
}
LIBRARIES = {'libguac': '25.1.0', 'libguac-terminal': '2.0.1',
             **{'libguac-client-' + x: '0.0.0' for x in ('rdp','ssh','vnc','telnet','kubernetes')}}
LIBDIR = 'stage-native/usr/local/lib/'
LINKS = {LIBDIR + base + '.so' + suffix: base + '.so.' + version
         for base, version in LIBRARIES.items() for suffix in ('', '.' + version.split('.')[0])}
# Directly requested by the current Debian 13 build pipeline; installed package versions are recorded, not pinned.
NATIVE_EXECUTABLES = ('stage-native/usr/local/sbin/guacd','stage-native/usr/local/bin/guacenc','stage-native/usr/local/bin/guaclog')
CORE_FILES = set(NATIVE_EXECUTABLES) | {
    'stage-native/usr/lib/x86_64-linux-gnu/freerdp3/libguac-common-svc-client.so',
    'stage-native/usr/lib/x86_64-linux-gnu/freerdp3/libguacai-client.so',
    'stage-client/guacamole.war',
    *('stage-client/extensions/guacamole-'+x+'-1.6.1.jar' for x in ('auth-jdbc-mysql','auth-ldap','auth-quickconnect','auth-totp','history-recording-storage')),
}
PACKAGES = frozenset('ca-certificates git jq curl zstd unzip zip file python3 build-essential pkg-config autoconf automake libtool-bin libcunit1-dev uuid-dev libcairo2-dev libpng-dev libpango1.0-dev libssh2-1-dev libssl-dev libvncserver-dev libtelnet-dev libwebsockets-dev libwebp-dev libvorbis-dev libogg-dev libpulse-dev libavcodec-dev libavformat-dev libavutil-dev libswscale-dev libjpeg62-turbo-dev freerdp3-dev libwinpr3-dev openjdk-21-jdk-headless maven firefox-esr passwd util-linux'.split())

def check(ok, msg):
    if not ok: raise ValueError(msg)

def keyvalues(path):
    result = {}
    for line in read_text(path).splitlines():
        if not line or line.startswith('#'): continue
        key, sep, val = line.partition('=')
        check(sep and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', key) and key not in result, f'Invalid/duplicate key in {path.name}')
        result[key] = val
    return result

def metadata(root, context):
    ev = root/'evidence'
    os_info = keyvalues(ev/'os-release.txt')
    check(os_info.get('ID') in ('debian','"debian"') and os_info.get('VERSION_ID') in ('13','"13"'), 'OS not Debian 13')
    check(read_text(ev/'architecture.txt') == 'amd64\n', 'Architecture mismatch')
    uname = read_text(ev/'uname.txt').splitlines()
    check(len(uname)==1 and uname[0].startswith('Linux ') and 'x86_64' in uname[0].split(), 'Invalid kernel/architecture evidence')
    packages = {}
    for line in read_text(ev/'debian-packages.txt').splitlines():
        fields = line.split('\t')
        check(len(fields)==2, 'Malformed package row')
        name, version = fields
        check(re.fullmatch(r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?',name) and re.fullmatch(r'[0-9][0-9A-Za-z.+:~-]*', version) and name not in packages, 'Invalid/duplicate package row')
        packages[name]=version
    missing=PACKAGES-{n.split(':')[0] for n in packages if ':' not in n or n.endswith(':amd64') or n.endswith(':all')}
    check(not missing, 'Missing installed build packages: '+', '.join(sorted(missing)))
    for part in ('server','client'):
        data=keyvalues(ev/(part+'-source.env'))
        check(set(data)=={'repository','branch','branch_head','commit','tree'} and re.fullmatch(r'[0-9a-f]{40}',data['branch_head']) and data['branch_head']!='0'*40, 'Invalid source evidence: '+part)
        check(all(data[k]==v for k,v in context[part].items()), 'Source evidence mismatch: '+part)
    native=read_text(ev/'native-toolchain.txt').splitlines()
    check(len(native)==5 and native[0]=='freerdp_major=3' and re.fullmatch(r'freerdp_version=3\.[0-9]+\.[0-9]+(?:[A-Za-z0-9.+~_-]*)?', native[1]) and native[2]=='cppflags=-Wno-error=deprecated-declarations' and native[3].startswith('gcc ') and native[4].startswith('GNU Make '), 'Native toolchain mismatch')
    client=re.sub(r'\x1b\[[0-9;]*m','',read_text(ev/'client-toolchain.txt'))
    identity_fields = re.findall(r'^build_(user|uid|gid)=', client, re.M)
    check(sorted(identity_fields) == ['gid', 'uid', 'user'], 'Client toolchain evidence: duplicate or missing build identity fields')
    for pattern in (r'^openjdk version "21\.', r'^javac 21\.', r'^Apache Maven [0-9]', r'^Mozilla Firefox [0-9]', r'^build_user=(?!root$)[^\s]+$', r'^build_uid=[1-9][0-9]*$', r'^build_gid=[1-9][0-9]*$'):
        check(re.search(pattern,client,re.M) is not None, 'Client toolchain evidence missing/mismatched: '+pattern)
    check(keyvalues(ev/'client-output.env')=={'war':'guacamole-1.6.1.war'}, 'Unexpected client WAR name')
    return len(packages)

def link_policy(items):
    actual={p:m['target'] for p,m in items.items() if m['type']=='symlink'}
    check(actual==LINKS, 'Baseline symlink topology mismatch')
    for link,target in LINKS.items():
        entry=items.get(LIBDIR+target,{})
        check(entry.get('type')=='file' and entry.get('bytes',0)>0, 'Invalid library target: '+link)

def runtime_minimum(items):
    for path in CORE_FILES:
        entry=items.get(path,{})
        check(entry.get('type')=='file' and entry.get('bytes',0)>0,'Missing core staged file: '+path)
    for path in NATIVE_EXECUTABLES:
        check(items[path]['mode'] & 0o100,'Native executable bit missing: '+path)
