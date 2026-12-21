import base64
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

os.umask(0o077)


def require(condition):
    if not condition:
        raise ValueError()


def port(value):
    require(type(value) is int and 0 < value < 65536)
    return str(value)


def docker(*args, data=None, check=True):
    return subprocess.run(['docker', *args], input=data or '', stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=check, encoding='utf-8')


def inspect(name):
    result = docker('inspect', '--type=container', name)
    item = json.loads(result.stdout)[0]
    require(re.fullmatch('[a-f0-9]{64}', item['Id']) and item['Name'] == '/' + name)
    return item


def deploy(conf, key, env):
    # Keep keys off argv and out of the environment. Reading from an inherited
    # descriptor also works for subscriber lists above the execve string limit.
    with tempfile.TemporaryFile() as f:
        f.write(base64.b64encode(conf.encode()))
        f.seek(0)
        script = key + '=$(cat <&' + str(f.fileno()) + ')\n' + DEPLOY
        result = subprocess.run(['/bin/bash', '-c', script], pass_fds=(f.fileno(),),
                                env=dict(PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                                         LANG='C.UTF-8', **env), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        # Raw diagnostics can include private material from Docker or Xray.
        require(result.returncode == 0 and b'---DEMENTIA_OK---' in result.stdout)
        print('---DEMENTIA_OK---')
