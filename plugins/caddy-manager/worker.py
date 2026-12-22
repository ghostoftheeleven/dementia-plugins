import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import tempfile

os.umask(0o077)
ROOT = Path('/opt/dementia-caddy')
ENV = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
MIB = 1024 * 1024
ACTIONS = {
    'install': ('install',), 'update': ('install',),
    'inspect': ('status', 'logs'), 'remove': ('remove',),
    'apply': ('config', 'restart', 'certificate', 'removeCertificate', 'hash', 'site', 'renameSite', 'removeSite'),
}


def require(condition):
    if not condition:
        raise ValueError()


def port(number):
    require(type(number) is int and 1 <= number <= 65535)
    return str(number)


def domain(value):
    name = value[2:] if value.startswith('*.') else value
    require(len(name) <= 249 and '.' in name and all(
        re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in name.split('.')))
    return value


def target(group, name):
    item = domain(name)
    if group == 'sites':
        item = item.replace('*.', '_wildcard_.')
    root = ROOT / group
    require(not root.is_symlink() and not (root / item).is_symlink())
    root.mkdir(exist_ok=True)
    return root / item


def replace_tree(source, dest):
    # Both staging and backup are on the destination filesystem.
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        backup = Path(tmp) / 'previous'
        if dest.exists():
            dest.rename(backup)
        try:
            source.rename(dest)
        except OSError:
            if backup.exists():
                backup.rename(dest)
            raise


def certificate(data):
    dest = target('certs', data['domain'])
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        stage = Path(tmp) / 'new'
        stage.mkdir()
        cert, key = stage / 'fullchain.pem', stage / 'privkey.pem'
        require(len(data['certPem']) <= 131072 and len(data['keyPem']) <= 16384)
        cert.write_text(data['certPem'], encoding='ascii')
        key.write_text(data['keyPem'], encoding='ascii')
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(str(cert), str(key), password='')
        replace_tree(stage, dest)


def publish(archive, dest):
    # Never extract tar metadata, symlinks, devices or absolute paths.
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        stage = Path(tmp) / 'new'
        stage.mkdir()
        total = count = 0
        with tarfile.open(fileobj=archive, mode='r|gz') as entries:
            for entry in entries:
                count += 1
                total += entry.size
                require(entry.type == tarfile.REGTYPE and entry.size >= 0 and not entry.sparse)
                require(count <= 5000 and total <= 120 * MIB)
                parts = entry.name.split('/')
                require(len(parts) <= 64 and all(part not in ('', '.', '..') for part in parts))
                path = stage.joinpath(*parts)
                path.parent.mkdir(parents=True, exist_ok=True)
                with entries.extractfile(entry) as src, path.open('xb') as out:
                    shutil.copyfileobj(src, out)
        require(count)
        replace_tree(stage, dest)
    print('---DEMENTIA_CADDY_SITE_OK---')


def receive(data):
    dest = target('sites', data['domain'])
    offset = data['offset']
    require(type(offset) is int and offset >= 0 and type(data['final']) is bool)
    content = base64.b64decode(data['content'], validate=True)
    require(0 < len(content) <= 2 * MIB and offset + len(content) <= 128 * MIB)
    # A single bounded partial upload per instance. The caller serializes the
    # whole transfer and verifies each response before sending the next chunk.
    partial = ROOT / '.site-upload'
    require(not partial.is_symlink())
    with partial.open('r+b' if offset else 'w+b') as upload:
        require(upload.seek(0, os.SEEK_END) == offset)
        upload.write(content)
        if data['final']:
            partial.unlink()
            upload.seek(0)
            digest = hashlib.sha256()
            for chunk in iter(lambda: upload.read(MIB), b''):
                digest.update(chunk)
            require(digest.hexdigest() == data['digest'])
            upload.seek(0)
            publish(upload, dest)


def hash_password(password):
    require(0 < len(password) <= 256 and not re.search(r'[\r\n\x00]', password))
    label = subprocess.check_output(['docker', 'container', 'inspect', '--format',
                                     '{{ index .Config.Labels "io.dementia-panel.managed" }}',
                                     'dementia-caddy'], env=ENV, stderr=subprocess.DEVNULL)
    require(label.strip() == b'caddy-manager')
    result = subprocess.check_output(['docker', 'exec', '-i', 'dementia-caddy', 'caddy', 'hash-password',
                                      '--algorithm', 'bcrypt'], env=ENV, input=(password + '\n').encode(),
                                     stderr=subprocess.DEVNULL)
    require(re.fullmatch(rb'\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}', result.strip()))
    print(result.decode().strip())


# Accept only directives emitted by buildCaddyfile. Caddy validates syntax
# against the pinned image before the active config can be replaced.
FIXED = {
    '{', '}', 'auto_https disable_redirects', 'respond @blocked "Forbidden" 403',
    'basic_auth {', 'encode zstd gzip', 'header {', '-Server',
    'Strict-Transport-Security "max-age=31536000; includeSubDomains"',
    'X-Content-Type-Options "nosniff"', 'X-Frame-Options "DENY"',
    'Referrer-Policy "strict-origin-when-cross-origin"', 'try_files {path} /index.html',
    'handle_errors {', '@404 expression {err.status_code} == 404', 'handle @404 {',
    '@has404 file /404.html', 'handle @has404 {', 'rewrite * /404.html', 'file_server',
    'transport http {', 'tls_insecure_skip_verify',
}
VARIABLE = re.compile(
    r'(?:email [a-z0-9._%+-]+@[a-z0-9.-]+|https?_port [0-9]{1,5}|(?:\*\.)?[a-z0-9.-]+ \{'
    r'|tls /certs/(?:\*\.)?[a-z0-9.-]+/fullchain\.pem /certs/(?:\*\.)?[a-z0-9.-]+/privkey\.pem'
    r'|@blocked not remote_ip [a-fA-F0-9:./ ]+|[A-Za-z0-9._@-]{1,64} \$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}'
    r'|root \* /sites/[a-z0-9._-]+|reverse_proxy https?://[a-z0-9.:\[\]-]+:[0-9]{1,5}(?: \{)?'
    r'|tls_server_name [a-z0-9.-]+)')


def deploy(data):
    mode, conf = data['mode'], data['caddyfile']
    require(isinstance(conf, str) and len(conf.encode()) <= 160 * 1024)
    require(bool(conf) == (mode in ('install', 'config')))
    for line in conf.split('\n'):
        if not line or line.strip(' ') in FIXED:
            continue
        require(VARIABLE.fullmatch(line.strip(' ')))
        if line.strip(' ').startswith(('root ', 'tls ')):
            require('..' not in line and not line.endswith('/.'))
    require(type(data['logLines']) is int and 20 <= data['logLines'] <= 500)
    env = dict(ENV, CADDY_MODE=mode, CADDY_HTTPS_PORT=port(data['httpsPort']),
               CADDY_HTTP_PORT='' if data['httpPort'] is None else port(data['httpPort']),
               CADDY_LOG_LINES=str(data['logLines']))
    # Keep Caddyfile out of argv and the exported environment.
    result = subprocess.run(['/bin/bash', '-c', 'CADDYFILE_B64=$(cat)\n' + DEPLOY],
                            env=env, input=base64.b64encode(conf.encode()), check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if mode == 'logs':
        sys.stdout.buffer.write(result.stdout[-512 * 1024:])
    elif mode == 'status':
        sys.stdout.buffer.write(result.stdout)
    else:
        print(result.stdout.strip().splitlines()[-1].decode())


def execute(op, data):
    mode = data['mode']
    require(mode in ACTIONS[op])
    fields = {
        'hash': {'password'}, 'certificate': {'domain', 'certPem', 'keyPem'},
        'removeCertificate': {'domain'}, 'removeSite': {'domain'},
        'renameSite': {'oldDomain', 'newDomain'},
        'site': {'domain', 'offset', 'final', 'digest', 'content'},
    }
    require(set(data) - {'mode'} == fields.get(mode, {'caddyfile', 'httpsPort', 'httpPort', 'logLines'}))
    require(not ROOT.is_symlink())
    if ROOT.exists():
        require(ROOT.stat().st_uid == os.geteuid() and not (ROOT.stat().st_mode & 0o022))
        require(all(not entry.is_symlink() for entry in ROOT.iterdir()))
    marker = ROOT / 'dementia.env'
    if marker.exists() or mode not in ('install', 'status', 'remove') or (mode == 'remove' and ROOT.exists()):
        require(marker.is_file() and not marker.is_symlink()
                and 'managed_by=dementia-panel-caddy-manager' in marker.read_text().splitlines())
    if mode == 'hash':
        return hash_password(data['password'])
    if mode == 'certificate':
        return certificate(data)
    if mode == 'site':
        return receive(data)
    if mode in ('removeSite', 'removeCertificate'):
        dest = target('sites' if mode == 'removeSite' else 'certs', data['domain'])
        if dest.exists():
            shutil.rmtree(dest)
        return
    if mode == 'renameSite':
        src, dest = target('sites', data['oldDomain']), target('sites', data['newDomain'])
        require(src != dest)
        if src.is_dir():
            replace_tree(src, dest)
        return
    deploy(data)


try:
    with os.fdopen(3, 'rb') as stream:
        request = json.load(stream)
    require(isinstance(request, dict))
    execute(sys.argv[1], request)
except (ValueError, KeyError, TypeError, OSError, AttributeError, IndexError, EOFError,
        subprocess.SubprocessError, tarfile.TarError):
    sys.exit('Caddy task rejected or failed')
