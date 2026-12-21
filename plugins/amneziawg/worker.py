DIRECTORY = Path('/opt/amnezia/awg')
PANEL_NAME = 'amnezia-awg'


def candidate(item):
    return any(s in (item['Name'] + '|' + item['Config']['Image']) for s in ('amnezia-awg', 'amneziawg'))


def managed(item):
    return (item['Name'] == '/' + PANEL_NAME and (DIRECTORY / 'demension.env').is_file()
            and any(m['Source'] == m['Destination'] == str(DIRECTORY) for m in item['Mounts']))


def inventory():
    if not shutil.which('docker'):
        return
    for name in docker('ps', '-a', '--format', '{{.Names}}').stdout.splitlines():
        item = inspect(name)
        if not candidate(item):
            continue
        ident = item['Id']
        running = item['State']['Running']
        print('---CONTAINER ' + '|'.join([name, item['Config']['Image'], str(running).lower(), ident]))
        if not running:
            continue
        for iface in ('awg0', 'wg0'):
            path = str(DIRECTORY / (iface + '.conf'))
            result = docker('exec', ident, 'cat', path, check=False)
            if result.returncode == 0:
                print('---CONF', path)
                print(result.stdout)
                print('---ENDCONF')
                break
        tool = docker('exec', ident, 'sh', '-c', 'command -v awg', check=False)
        print('---TOOL', 'awg' if tool.returncode == 0 else 'wg')
        clients = docker('exec', ident, 'cat', str(DIRECTORY / 'clientsTable'), check=False)
        if clients.returncode == 0:
            print('---CLIENTS')
            print(clients.stdout)
            print('---ENDCLIENTS')
        if managed(item):
            print('---DEMENTIA')


def config(conf):
    require(conf.startswith('[Interface]\n'))
    # Never accept wg-quick hooks, DNS commands or unrecognised directives.
    keys = ('PrivateKey Address ListenPort Jc Jmin Jmax S1 S2 S3 S4 H1 H2 H3 H4 HeaderProtectionKey '
            'ContentPaddingAddition RekeyAfterTime RekeyTimeout RejectAfterTime KeepaliveTimeout '
            'MaxHandshakeAttempts RandomTrailers DisableCookies PublicKey PresharedKey AllowedIPs').split()
    for line in conf.split('\n'):
        if line in ('', '[Interface]', '[Peer]'):
            continue
        key, value = line.split(' = ', 1)
        require(key in keys and re.fullmatch(r'[A-Za-z0-9/+.,:=_-]{1,128}', value))
    require(re.search(r'^PrivateKey = [a-zA-Z0-9+/]{43}=$', conf, re.M))
    return conf


def environment(data):
    network = str(ipaddress.IPv4Network(data['network']))
    return {'AWG_PORT': port(data['port']), 'AWG_NETWORK': network}


def execute(op, data):
    if op == 'inspect':
        return inventory()
    if op == 'install':
        conf = config(data['conf'])
        env = environment(data)
        require(re.search(r'^ListenPort = ' + env['AWG_PORT'] + '$', conf, re.M))
        replace = data['replaceId']
        if replace:
            require(re.fullmatch('[a-f0-9]{64}', replace))
            old = json.loads(docker('inspect', '--type=container', replace).stdout)[0]
            require(old['Id'] == replace and candidate(old))
            key = re.search(r'^PrivateKey = (.+)$', conf, re.M).group(1)
            require(any(re.search(r'^\s*PrivateKey\s*=\s*' + re.escape(key) + r'\s*$',
                                  docker('exec', replace, 'cat', str(DIRECTORY / path), check=False).stdout, re.M)
                        for path in ('awg0.conf', 'wg0.conf')))
        env['REPLACE_CONTAINER_ID'] = replace
        return deploy(conf, 'AWG_CONF_B64', env)
    require(op in ('sync', 'apply', 'poll'))
    name, iface, tool = data['name'], data['iface'], data['tool']
    require(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}', name))
    require(iface in ('awg0', 'wg0') and tool in ('awg', 'wg'))
    path = str(DIRECTORY / (iface + '.conf'))
    require(data['confPath'] == path)
    item = inspect(name)
    require(candidate(item))
    ident = item['Id']
    if op == 'poll':
        lines = docker('exec', ident, tool, 'show', iface, 'dump').stdout.splitlines()
        require(lines)
        print('interface')
        for line in lines[1:]:
            fields = line.split('\t')
            if len(fields) >= 7:
                fields[1:4] = ['-', '-', '-']
                print('\t'.join(fields))
        return
    conf = config(data['conf'])
    if op == 'apply' and data['managed']:
        require(managed(item))
        env = environment(data)
        with tempfile.NamedTemporaryFile(dir=DIRECTORY, mode='w', delete=False) as f:
            for k, v in env.items():
                print(k + '=' + v, file=f)
        os.replace(f.name, DIRECTORY / 'demension.env')
    docker('exec', '-i', ident, 'sh', '-c',
           'set -e; umask 077; tmp=$(mktemp "$1.XXXXXX"); cat > "$tmp"; mv -f "$tmp" "$1"',
           'write', path, data=conf)
    if op == 'apply':
        docker('restart', ident)
    else:
        docker('exec', ident, 'sh', '-c',
               'set -e; umask 077; tmp=$(mktemp); trap \'rm -f "$tmp"\' EXIT; '
               '"$1-quick" strip "$2" > "$tmp"; "$1" syncconf "$3" "$tmp"', 'sync', tool, path, iface)
