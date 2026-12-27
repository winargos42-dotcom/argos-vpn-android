"""Test the signed APK after release.sh has verified and installed it on a clean CI AVD."""
import base64
import json
import os
import re
import subprocess
import sys
import time
from xml.etree import ElementTree

PKG = 'win.argosssss.vpn'
GUEST = 'VPS2 Гость'
IMPORT = 'Импорт ключей'
SUBMIT = 'Импортировать'
AUTO = 'Сервер. Автовыбор'
SELECTED = 'Сервер. ' + GUEST


def fixture():
    # Synthetic UUID. No tunnel is started and no API call is made by this test.
    data = dict(v='2', ps='Guest', add='162.35.34.118', port='10443',
                id='00000000-0000-4000-8000-000000000001', aid='0',
                scy='auto', net='tcp', tls='tls', sni='162.35.34.118')
    raw = json.dumps(data, separators=(',', ':')).encode('ascii')
    return 'vmess://' + base64.b64encode(raw).decode('ascii').rstrip('=')


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def parse(xml):
    start = xml.find('<hierarchy')
    end = xml.rfind('</hierarchy>')
    if start < 0 or end < start:
        return []
    root = ElementTree.fromstring(xml[start:end + len('</hierarchy>')])
    return [n.attrib for n in root.iter('node') if n.get('package') == PKG]


def is_label(node, text):
    return any(node.get(key, '').casefold() == text.casefold() for key in ('text', 'content-desc'))


def find(nodes, action):
    if action == 'field':
        hits = [n for n in nodes if n.get('class') == 'android.widget.EditText']
    elif action == SUBMIT:
        hits = [n for n in nodes if n.get('resource-id') == 'android:id/button1' and is_label(n, SUBMIT)]
    elif action in (IMPORT, AUTO):
        # The child TextView repeats the accessible label of its parent button.
        hits = [n for n in nodes if n.get('content-desc') == action and n.get('clickable') == 'true']
    elif action == GUEST:
        hits = [n for n in nodes if n.get('class') == 'android.widget.CheckedTextView' and is_label(n, GUEST)]
    else:
        raise RuntimeError('Unexpected tap target')
    hits = [n for n in hits if n.get('enabled') == 'true']
    require(len(hits) <= 1, 'Ambiguous ' + action)
    return hits[0] if hits else None


def coords(node):
    m = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', node.get('bounds', ''))
    require(m, 'Missing tap bounds')
    x, y, right, bottom = map(int, m.groups())
    require(0 <= x < right <= 720 and 0 <= y < bottom <= 1280, 'Expected 720x1280 emulator')
    return str((x + right) // 2), str((y + bottom) // 2)


def run(serial):
    require(os.getenv('GITHUB_ACTIONS') == 'true' and re.fullmatch(r'emulator-\d+', serial),
            'Only the disposable GitHub Actions emulator is supported')

    def adb(*args, timeout=30):
        result = subprocess.run(['adb', '-s', serial, *args], capture_output=True, timeout=timeout)
        require(result.returncode == 0, 'ADB failed at ' + args[0])
        return result.stdout.decode('utf-8', 'replace').replace('\r', '').strip()

    def shell(*args, timeout=30):
        return adb('shell', *args, timeout=timeout)

    def guard():
        require(adb('emu', 'avd', 'name').splitlines()[:1] == ['argos-test']
                and shell('getprop', 'ro.kernel.qemu') == '1'
                and shell('getprop', 'ro.build.version.sdk') == '35'
                and shell('getprop', 'sys.boot_completed') == '1', 'Wrong emulator')

    def wait(stage, predicate):
        print('Guest UI:', stage, flush=True)
        deadline = time.monotonic() + 42
        while time.monotonic() < deadline:
            try:
                nodes = parse(adb('exec-out', 'uiautomator', 'dump', '/dev/tty', timeout=14))
            except (subprocess.TimeoutExpired, ElementTree.ParseError):
                nodes = []
            if nodes:
                result = predicate(nodes)
                if result:
                    return result
            time.sleep(0.6)
        raise RuntimeError('Guest UI timed out at ' + stage)

    def tap(action):
        target = wait(action, lambda nodes: find(nodes, action))
        shell('input', 'tap', *coords(target))
        time.sleep(0.45)

    def saved(nodes):
        return any(is_label(n, SELECTED) for n in nodes) and any(is_label(n, 'Подключить') for n in nodes)

    guard()
    wait('empty installation', lambda ns: any(is_label(n, 'Добавьте ключ') for n in ns)
         and not any(is_label(n, 'Подключить') for n in ns))
    tap(IMPORT)
    tap('field')
    wait('focused field', lambda ns: (find(ns, 'field') or {}).get('focused') == 'true')
    data = fixture()
    require(re.fullmatch('vmess://[A-Za-z0-9+/]+', data), 'Invalid fixture')
    for offset in range(0, len(data), 48):
        shell('input', 'text', data[offset:offset + 48])
    tap(SUBMIT)
    wait('imported', lambda ns: any(is_label(n, 'Сохранён сервер ' + GUEST + '.') for n in ns))
    tap(AUTO)
    tap(GUEST)
    wait('guest selected', saved)
    guard()
    shell('am', 'force-stop', PKG)
    launch = shell('am', 'start', '-W', '-n', PKG + '/.MainActivity', timeout=75)
    require('Status: ok' in launch, 'Relaunch failed')
    wait('restored after restart', saved)
    require(not re.search(r'\b(?:tun|argos)\d+:', shell('ip', 'link')), 'Unexpected VPN interface')
    print('PASS signed guest import, manual selection and storage after restart, no VPN launched')


if __name__ == '__main__':
    run(sys.argv[1])
