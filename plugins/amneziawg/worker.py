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


def update_image(data):
    require(set(data) == {'mode', 'port'} and data['mode'] in ('check', 'update'))
    env = dict(PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', LANG='C.UTF-8',
               AWG_CONTAINER=PANEL_NAME, AWG_PORT=port(data['port']), AWG_MODE=data['mode'])
    require(managed(inspect(PANEL_NAME)))
    result = subprocess.run(['timeout', '--signal=TERM', '--kill-after=30s', '18m', '/bin/bash', '-c', UPDATE],
                            env=env, stdin=subprocess.DEVNULL, capture_output=True)
    # Only the node update protocol is public. Diagnostics may contain peer keys.
    for line in result.stdout.splitlines():
        if re.fullmatch(rb'---DEMENTIA_IMAGE--- sha256:[a-f0-9]{64} sha256:[a-f0-9]{64}', line) or line in (
            b'---DEMENTIA_UPDATED---', b'---DEMENTIA_ROLLED_BACK---',
            b'---DEMENTIA_CONFIG_MISMATCH---', b'---DEMENTIA_BACKUP_EXISTS---'
        ):
            print(line.decode('ascii'))
    if b'---DEMENTIA_ROLLBACK_FAILED---' in result.stderr.splitlines():
        print('---DEMENTIA_ROLLBACK_FAILED---', file=sys.stderr)
    if result.returncode:
        sys.exit(124 if result.returncode in (124, 137) else 1)


def extra_ports(op, data):
    import hashlib
    keys = {'mode', 'name', 'port'}
    require(op in ('inspect', 'apply'))
    require(set(data) == (keys if op == 'inspect' else keys | {'ports', 'rulesHash'}))
    name, target = data['name'], port(data['port'])
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', name))

    def template(script):
        return script.replace('AWG_NAME', name).replace('@TARGET@', target)

    if op == 'inspect':
        script = template(PORTS['health'])
    else:
        ports = data['ports']
        require(type(ports) is list and len(ports) < len(PORTS['rules']))
        rules = template(PORTS['rules'][len(ports)])
        for i, value in enumerate(ports):
            rules = rules.replace('@PORT' + str(i) + '@', port(value))
        require(len(set(ports)) == len(ports) and data['port'] not in ports)
        require(hashlib.sha256(rules.encode()).hexdigest() == data['rulesHash'])
        if ports:
            require(candidate(inspect(name)))
            script = PORTS['install'].replace('@RULES@', base64.b64encode(rules.encode()).decode('ascii'))
        else:
            script = PORTS['remove']
    result = subprocess.run(['/bin/sh', '-c', script], stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=60, check=True)
    for line in result.stdout.splitlines():
        if re.fullmatch(rb'(RULES|PRE) [0-9]+|---PORTS [1-4] [0-9.]+', line):
            print(line.decode('ascii'))


def execute(op, data):
    if data.get('mode') == 'extraPorts':
        return extra_ports(op, data)
    if op == 'update':
        return update_image(data)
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
