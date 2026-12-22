# The image, ports, volumes and environment are immutable at installation time.
import json
import os
import shutil
import subprocess
import sys

def require(ok):
    if not ok:
        raise ValueError()

def docker(*args, check=True):
    return subprocess.run(['docker', *args], check=check, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=360, text=True)

def status():
    result = docker('container', 'inspect', name, check=False)
    if result.returncode:
        require('No such' in result.stderr)
        return 'missing'
    info = json.loads(result.stdout)[0]
    labels = info['Config']['Labels'] or {}
    require(labels.get('dementia.managed') == '1' and labels.get('dementia.plugin') == plugin)
    return info['State']['Status']

def prepare_engine():
    if shutil.which('docker'):
        return
    # Ask the host package manager for its signed distribution package only on first installation.
    def run(*args):
        subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=300, check=True,
                       env={**os.environ, 'DEBIAN_FRONTEND': 'noninteractive'})
    if shutil.which('apt-get'):
        run('apt-get', 'update')
        run('apt-get', 'install', '-y', '--no-remove', 'docker.io')
    elif shutil.which('dnf'):
        run('dnf', 'install', '-y', 'moby-engine')
    else:
        raise ValueError()
    run('systemctl', 'enable', '--now', 'docker.service')

def deploy(port):
    docker('pull', image)
    old = status()
    backup = name + '-previous'
    if old != 'missing':
        docker('rename', name, backup)
        try:
            if old == 'running':
                docker('stop', backup)
        except Exception:
            docker('rename', backup, name)
            raise
    try:
        # --rm would discard the service at reboot. Keep the existing named volume.
        docker('run', '-d', '--restart', 'unless-stopped', '--name', name,
               '--label', 'dementia.managed=1', '--label', 'dementia.plugin=' + plugin,
               '-p', str(port) + ':8080/tcp', *options, image)
        require(status() == 'running')
    except Exception:
        if status() != 'missing':
            docker('rm', '-f', name)
        if old != 'missing':
            docker('rename', backup, name)
            if old == 'running':
                docker('start', name)
        raise
    if old != 'missing':
        docker('rm', backup)

def main(op, data):
    require(type(data) is dict)
    if op in ('install', 'update') or (op == 'apply' and 'image' in data):
        require(set(data) == {'image', 'port'} and data['image'] == image)
        require(type(data['port']) is int and 1024 <= data['port'] <= 65535)
        if op == 'install':
            prepare_engine()
        deploy(data['port'])
    elif op == 'inspect' and data == {}:
        print(status())
    elif op == 'remove' and data == {}:
        if status() != 'missing':
            docker('rm', '-f', name)
    elif op == 'apply' and data == {'restart': True}:
        require(status() != 'missing')
        docker('restart', name)
    elif op == 'inspect' and set(data) == {'tail'} and type(data['tail']) is int and 1 <= data['tail'] <= 500:
        require(status() != 'missing')
        result = docker('logs', '--tail', str(data['tail']), name)
        print(result.stdout + result.stderr, end='')
    else:
        raise ValueError()

if __name__ == '__main__':
    try:
        with os.fdopen(3, 'rb') as stream:
            main(sys.argv[1], json.load(stream))
    except (ValueError, KeyError, TypeError, OSError, AttributeError, IndexError, subprocess.SubprocessError):
        sys.exit('Docker operation failed. Verify service ownership and installed worker version.')
