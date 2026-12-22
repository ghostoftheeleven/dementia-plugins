# Deployed script, image tags, file paths and commands are pinned locally.
def port(value):
    require(re.fullmatch(r'[1-9][0-9]{0,4}', str(value)) and int(value) <= 65535)


def execute(operation, p):
    require(set(p) == {'mode', 'webPort', 'token', 'requireToken', 'webBindLocal', 'domain',
                       'httpsMode', 'httpsPort', 'excludePorts', 'certPem', 'keyPem', 'vtApiKey'})
    mode = p['mode']
    require(mode in {
        'inspect': ('status',), 'install': ('install',), 'update': ('update',), 'remove': ('remove',),
        'apply': ('restart', 'set_auth', 'enable_https', 'renew_cert', 'disable_https'),
    }[operation])
    require(type(p['webPort']) is int and 1024 <= p['webPort'] <= 65535 and p['webPort'] != 3000)
    require(type(p['requireToken']) is bool and type(p['webBindLocal']) is bool)
    require(re.fullmatch(r'[A-Za-z0-9._~-]{0,256}', p['token']))
    require(not p['requireToken'] or p['token'] or mode in ('remove', 'status', 'renew_cert'))
    require(re.fullmatch(r'[^\x00-\x1f]{0,256}', p['vtApiKey']))
    require(p['httpsMode'] in ('', 'dns', 'alpn'))
    domain = p['domain']
    if domain:
        require(len(domain) <= 253 and '.' in domain and all(
            re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
            for label in domain.split('.')))
    require(isinstance(domain, str) and (domain or mode not in ('enable_https', 'renew_cert')))
    if p['httpsPort'] not in ('', 'auto'):
        port(p['httpsPort'])
    require(isinstance(p['excludePorts'], str) and len(p['excludePorts']) <= 60000)
    if p['excludePorts']:
        for entry in p['excludePorts'].split(','):
            port(entry)
    env = {
        'MP_MODE': mode, 'MP_WEB_PORT': str(p['webPort']), 'MP_TOKEN': p['token'],
        'MP_REQUIRE_TOKEN': str(int(p['requireToken'])), 'MP_WEB_BIND_LOCAL': str(int(p['webBindLocal'])),
        'MP_VT_API_KEY': p['vtApiKey'], 'MP_HTTPS_DOMAIN': domain, 'MP_HTTPS_MODE': p['httpsMode'],
        'MP_HTTPS_PORT': str(p['httpsPort']), 'MP_EXCLUDE_PORTS': p['excludePorts'],
    }
    for key, name, pattern in [('certPem', 'MP_CERT_B64', 'CERTIFICATE'),
                               ('keyPem', 'MP_KEY_B64', '(?:RSA |EC |)PRIVATE KEY')]:
        pem = p[key].replace('\r\n', '\n').strip()
        if p['httpsMode'] == 'dns' and mode in ('enable_https', 'renew_cert'):
            require(len(pem) <= 65536 and re.fullmatch(
                r'(?:-----BEGIN ' + pattern + r'-----\n[A-Za-z0-9+/=\n]+-----END ' + pattern + r'-----\s*)+', pem))
            env[name] = base64.b64encode((pem + '\n').encode()).decode()
        else:
            require(not pem)
    # Shell variables stay local. Avoid passing secrets to Docker and its subprocesses.
    script = 'export -n MP_TOKEN MP_VT_API_KEY MP_CERT_B64 MP_KEY_B64\n' + DEPLOY
    subprocess.run(['/bin/bash', '-s'], input=script.encode(), check=True,
                   env={**env, 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root', 'LANG': 'C.UTF-8'},
                   stderr=subprocess.DEVNULL)
