DIRECTORY = Path('/opt/dementia-xray')
NAME = 'dementia-xray'


def preflight(data):
    ports = [port(data['port'])]
    if data['cdnPort'] is not None:
        ports.append(port(data['cdnPort']))
    if shutil.which('docker') and NAME in docker('ps', '-a', '--format', '{{.Names}}').stdout.splitlines():
        if not (DIRECTORY / 'dementia.env').is_file():
            return 'FOREIGN_CONTAINER'
        if inspect(NAME)['State']['Running']:
            return 'OK'
    for number in ports:
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(('0.0.0.0', int(number)))
            except OSError:
                return 'PORT_IN_USE'
    return 'OK'


def config(conf):
    x = json.loads(conf)
    require(set(x) == {'log', 'api', 'stats', 'policy', 'inbounds', 'outbounds', 'routing'})
    require(x['log'] == {'loglevel': 'warning'})
    require(x['outbounds'] == [{'protocol': 'freedom', 'tag': 'direct'}, {'protocol': 'blackhole', 'tag': 'block'}])
    api, reality, *cdn = x['inbounds']
    require(api == {'tag': 'api', 'listen': '127.0.0.1', 'port': 10085, 'protocol': 'dokodemo-door',
                    'settings': {'address': '127.0.0.1'}})
    require(len(cdn) <= 1)
    for inbound in [reality, *cdn]:
        require(inbound['protocol'] == 'vless' and inbound['listen'] == '0.0.0.0')
        port(inbound['port'])
        stream = inbound['streamSettings']
        require(stream['network'] in ('tcp', 'xhttp'))
        if inbound is reality:
            require(stream['security'] == 'reality' and stream['realitySettings']['privateKey'])
        else:
            require(stream['security'] == 'tls')
            for cert in stream['tlsSettings']['certificates']:
                require(set(cert) == {'certificate', 'key'})
    return conf


def execute(op, data):
    if op == 'inspect':
        print(preflight(data))
        return
    if op == 'install':
        conf = config(data['conf'])
        expected = [data['port']] + ([] if data['cdnPort'] is None else [data['cdnPort']])
        require([i['port'] for i in json.loads(conf)['inbounds'][1:]] == expected)
        require(preflight(data) == 'OK')
        return deploy(conf, 'XRAY_CONF_B64', {
            'XRAY_IMAGE': IMAGE, 'VLESS_PORT': port(data['port']),
            'XRAY_CDN_PORT': '' if data['cdnPort'] is None else port(data['cdnPort']),
        })
    require(op in ('sync', 'apply', 'poll'))
    item = inspect(NAME)
    require((DIRECTORY / 'dementia.env').is_file() and any(
        m['Source'] == str(DIRECTORY) and m['Destination'] == '/etc/xray' for m in item['Mounts']))
    if op == 'poll':
        print(docker('exec', item['Id'], '/usr/local/bin/xray', 'api', 'statsquery',
                     '-s', '127.0.0.1:10085', '-reset').stdout, end='')
        return
    conf = config(data['conf'])
    with tempfile.NamedTemporaryFile(dir=DIRECTORY, mode='w', suffix='.json', delete=False) as f:
        f.write(conf)
    tmp = Path(f.name)
    try:
        docker('run', '--rm', '--user', '0:0', '--network', 'none', '-v', str(DIRECTORY) + ':/etc/xray:ro',
               item['Image'], 'run', '-test', '-c', '/etc/xray/' + tmp.name)
        os.replace(tmp, DIRECTORY / 'config.json')
    finally:
        if tmp.exists():
            tmp.unlink()
    docker('restart', item['Id'])
