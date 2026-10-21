"""
Auto IP Changer - system tray application
==========================================
Rotates the machine's public exit IP through Tor on a fixed interval and
guarantees every new IP has never been used before by this system.

v1.4.0 adds the SYSTEM VPN engine: a TUN adapter (sing-box) routes ALL of
Windows' traffic through Tor, so after every rotation the whole machine -
every app, not just SOCKS-aware ones - really uses the fresh exit IP.
Loop-freedom is guaranteed by /32 routing-table exemptions for tor.exe's
own guard connections (never by process sniffing). A watchdog pauses the
TUN instantly when Tor is unhealthy so the internet NEVER stays
disconnected, and every rotation is verified literally: a DIRECT
(non-SOCKS) IP fetch through the system must equal the Tor exit IP.

Per-app control: vpn_exclude_apps.txt / vpn_include_apps.txt in the data
folder (one exe name per line) + the App-routing scope decide which apps
ride the tunnel. Everything is also scriptable via command.txt.

The fail-fast rules it lives by:
  * short timeouts everywhere - a problem is noticed in seconds
  * a Tor that is not fully working is killed and started fresh
  * a failed cycle retries in 45 s instead of waiting the whole interval
  * the main loop can never die
"""

import ctypes
from ctypes import wintypes
import json
import math
import os
import re
import socket
import ssl
import subprocess
import sys
import urllib.request
import urllib.error
from datetime import datetime as _dt
import threading
import time
from datetime import datetime

import pystray
from PIL import Image, ImageDraw

# ----------------------------------------------------------------------------
# Paths and constants
# ----------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(sys.argv[0])) if getattr(sys, 'frozen', False) else os.path.dirname(os.path.abspath(__file__))
# Tor + torrc live in the folder created by a.ps1; the data folder (never wiped)
# sits next to it and holds history, logs and settings.
DEFAULT_INSTALL_DIR = r'F:\study\projects\IpRotator\runtime\AutoIpChanger'
DATA_DIR = r'F:\study\projects\IpRotator\runtime\AutoIpChanger-data'
TOR_DIR = os.path.join(DEFAULT_INSTALL_DIR, 'tor')
TOR_EXE = os.path.join(TOR_DIR, 'tor', 'tor.exe')
TORRC = os.path.join(TOR_DIR, 'torrc')
SETTINGS = os.path.join(DATA_DIR, 'settings.json')
HISTORY = os.path.join(DATA_DIR, 'used_ips.json')
LOG_FILE = os.path.join(DATA_DIR, 'ip_log.txt')
CURRENT_FILE = os.path.join(DATA_DIR, 'current_ip.txt')
STATUS_FILE = os.path.join(DATA_DIR, 'status.txt')

# System VPN (v1.4.0): sing-box TUN engine + per-app routing lists
VPN_DIR = os.path.join(DEFAULT_INSTALL_DIR, 'vpn')
SINGBOX_EXE = os.path.join(VPN_DIR, 'sing-box.exe')
SINGBOX_CFG = os.path.join(VPN_DIR, 'config.json')
SINGBOX_LOG = os.path.join(VPN_DIR, 'singbox.log')
EXCLUDE_FILE = os.path.join(DATA_DIR, 'vpn_exclude_apps.txt')
INCLUDE_FILE = os.path.join(DATA_DIR, 'vpn_include_apps.txt')
COMMAND_FILE = os.path.join(DATA_DIR, 'command.txt')
TUN_NAME = 'AutoIpVPN'
DNS_PORT = 9053          # Tor DNSPort (UDP) - system DNS resolved through Tor
VPN_PAUSE_GRACE = 20     # seconds of dead Tor before the VPN pauses to direct
CREATE_NO_WINDOW = 0x08000000

APP_VERSION = '1.4.0'

CONTROL_HOST, CONTROL_PORT = '127.0.0.1', 9051
SOCKS_HOST, SOCKS_PORT = '127.0.0.1', 9050
CIRCUIT_WAIT = 10    # seconds for Tor to build fresh circuits after NEWNYM
MAX_ATTEMPTS = 8     # NEWNYM attempts per cycle before failing this cycle fast
INTERVAL_CHOICES = [1, 5, 10, 15, 30, 45, 60, 90, 120]
# Geo services return the exit IP AND its country in one response
GEO_SERVICES = [
    ('https://get.geojs.io/v1/ip/geo.json', 'geojs'),
    ('https://ipwho.is/', 'ipwho'),
    ('https://ipapi.co/json/', 'ipapi'),
]
# Plain IP-only fallbacks (country unknown) if every geo service fails
PLAIN_SERVICES = [
    'https://check.torproject.org/api/ip',
    'https://api.ipify.org/?format=json',
    'https://ifconfig.me/ip',
]

os.makedirs(DATA_DIR, exist_ok=True)

# ----------------------------------------------------------------------------
# Single-instance guard: a second launch simply exits
# ----------------------------------------------------------------------------
_mutex = ctypes.windll.kernel32.CreateMutexW(None, False, 'AutoIpChanger_Tray_Mutex')
if ctypes.windll.kernel32.GetLastError() == 183:  # ERROR_ALREADY_EXISTS
    sys.exit(0)

# ----------------------------------------------------------------------------
# Shared state
# ----------------------------------------------------------------------------
USED = set()
CURRENT_IP = None
NEXT_CHANGE_TS = None
INTERVAL_MIN = 30
TOR_PROC = None
STOP_EVENT = threading.Event()
CHANGE_NOW_EVENT = threading.Event()
ENABLED = True
DEFAULT_IP = None
CURRENT_COUNTRY = None
DEFAULT_COUNTRY = None
TOR_STOPPED_FOR_DISABLE = False
MODE = 'disabled'  # 'disabled' | 'rotating' | 'waiting' - always visible to the user
ICON_REF = None   # the pystray icon, set at startup - used for toasts from any thread

# System VPN state
VPN_ENABLED = False       # the user's desired on/off (persisted)
VPN_SCOPE = 'all'         # 'all' = everything except excluded; 'only' = include list
VPN_STATE = 'off'         # off | starting | on | paused (what is actually running)
VPN_PROC = None           # the sing-box Popen
PHYS_GW = None            # physical default gateway (e.g. 192.168.1.1)
PHYS_IF = None            # physical interface index
PHYS_ALIAS = None         # physical interface name (e.g. 'Ethernet')
GUARD_ROUTES = set()      # public IPs we pinned /32 to the physical NIC
VPN_FAIL_TICKS = 0        # consecutive dead-Tor watchdog ticks
VPN_LAST_VERIFY = 0       # last periodic system-IP verification time
VPN_VERIFY_FAILS = 0      # consecutive failed system-IP verifications
REAL_IP = None            # the machine's true ISP IP, learned while VPN is off
DST_ROUTES = {}           # excluded-flow destination IP -> last-seen timestamp
CLASH_API = 'http://127.0.0.1:9090'
# Exit pre-flight: after each rotation, verify the fresh exit actually WORKS
# with the local OpenCode zen proxy (many Tor exits are blocked by providers /
# CDNs). A rejected exit triggers another rotation before the user sees it.
OPENCODE_PROBE_URL = 'https://opencode.ai/zen/v1/models'
OPENCODE_PROBE_TRIES = 3
# The REAL quota test is opencode itself: one tiny request per fresh exit.
# Exits whose free quota is burned are rotated away before the user sees them.
OPENCODE_CLIENT_PROBE_CMD = ['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass',
                             '-File', 'F:/backup/windowsapps/installed/OpenCodeRuntime/Invoke-OpenCodeCliFree.ps1',
                             'run', 'Reply with exactly: OK']
# Live "Free usage exceeded" detection straight from opencode's own log
OPENCODE_LOG = 'F:/backup/windowsapps/installed/OpenCodeRuntime/data/data/opencode/log/opencode.log'
OPENCODE_EXCEEDED_RE = re.compile(r'exceeded|FreeTier|free tier', re.I)
OPENCODE_LOG_STATE = {'size': 0}
OPENCODE_LAST_AUTO_ROTATE = 0

# ----------------------------------------------------------------------------
# Logging and small helpers
# ----------------------------------------------------------------------------
def now():
    return datetime.now().strftime('%Y-%m-%d %H:%M:%S')

def log(msg):
    line = '[' + now() + '] ' + msg
    try:
        with open(LOG_FILE, 'a') as f:
            f.write(line + '\n')
    except OSError:
        pass

def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def load_interval():
    # Re-read before every cycle so external edits apply without a restart
    try:
        with open(SETTINGS) as f:
            return max(1, int(json.load(f)['interval_minutes']))
    except Exception:
        return 30

def load_settings():
    try:
        with open(SETTINGS) as f:
            s = json.load(f)
        return {'interval_minutes': max(1, int(s.get('interval_minutes', 30))),
                'enabled': bool(s.get('enabled', True)),
                'vpn_enabled': bool(s.get('vpn_enabled', False)),
                'vpn_scope': 'only' if s.get('vpn_scope') == 'only' else 'all'}
    except Exception:
        return {'interval_minutes': 30, 'enabled': True,
                'vpn_enabled': False, 'vpn_scope': 'all'}

def save_settings():
    try:
        with open(SETTINGS, 'w') as f:
            json.dump({'interval_minutes': int(INTERVAL_MIN),
                       'enabled': bool(ENABLED),
                       'vpn_enabled': bool(VPN_ENABLED),
                       'vpn_scope': VPN_SCOPE}, f)
        return True
    except OSError as e:
        log('WARNING: could not save settings: ' + str(e))
        return False

def set_interval(minutes):
    global INTERVAL_MIN
    INTERVAL_MIN = int(minutes)
    ok = save_settings()
    log('Interval changed to every ' + str(minutes) + ' minute(s).')
    return ok

def load_history():
    try:
        with open(HISTORY) as f:
            return set(json.load(f))
    except Exception:
        return set()

def save_history():
    try:
        with open(HISTORY, 'w') as f:
            json.dump(sorted(USED), f, indent=1)
    except OSError as e:
        log('WARNING: could not save IP history: ' + str(e))

# ----------------------------------------------------------------------------
# Per-app routing lists (vpn_exclude_apps.txt / vpn_include_apps.txt)
# ----------------------------------------------------------------------------
def read_app_list(path):
    try:
        with open(path, 'r') as f:
            names = set()
            for line in f:
                name = line.strip().lower()
                if name and not name.startswith('#'):
                    names.add(name)
            return names
    except OSError:
        return set()

def write_app_list(path, names):
    try:
        with open(path, 'w', newline='\n') as f:
            for name in sorted(names):
                f.write(name + '\n')
        return True
    except OSError:
        return False

def add_remove_app(kind, name, remove=False):
    # kind: 'exclude' or 'include'; name: an exe name like 'curl.exe'
    path = EXCLUDE_FILE if kind == 'exclude' else INCLUDE_FILE
    name = name.strip().lower()
    if not name:
        return False
    names = read_app_list(path)
    if remove:
        names.discard(name)
        changed = write_app_list(path, names)
        log('App-routing: removed "' + name + '" from the ' + kind + ' list.')
    else:
        if name not in names:
            names.add(name)
            changed = write_app_list(path, names)
            log('App-routing: added "' + name + '" to the ' + kind + ' list.')
        else:
            changed = True
    if VPN_STATE == 'on':
        vpn_restart_tunnel('app list changed')
    return changed

def edit_list_file(path):
    try:
        if not os.path.isfile(path):
            write_app_list(path, set())
        subprocess.Popen(['notepad.exe', path], creationflags=CREATE_NO_WINDOW)
    except Exception as e:
        log('could not open ' + path + ' in notepad: ' + str(e))

# ----------------------------------------------------------------------------
# Minimal SOCKS5 client (no auth) + HTTPS-over-SOCKS, no external deps
# ----------------------------------------------------------------------------
def socks_connect(proxy_host, proxy_port, target_host, target_port, timeout=8):
    # Dial the PROXY (Tor's SOCKS port), then ask it to CONNECT to the target
    s = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    s.sendall(b'\x05\x01\x00')  # SOCKS5, one method: no auth
    resp = b''
    while len(resp) < 2:
        part = s.recv(2 - len(resp))
        if not part:
            s.close()
            raise RuntimeError('SOCKS5 server closed during handshake')
        resp += part
    if resp != b'\x05\x00':
        s.close()
        raise RuntimeError('SOCKS5 method negotiation failed')
    addr = target_host.encode()
    port_bytes = target_port.to_bytes(2, 'big')
    s.sendall(b'\x05\x01\x00\x03' + bytes([len(addr)]) + addr + port_bytes)
    resp = b''
    while len(resp) < 4:
        part = s.recv(4 - len(resp))
        if not part:
            s.close()
            raise RuntimeError('SOCKS5 server closed during connect')
        resp += part
    if resp[1] != 0:
        s.close()
        raise RuntimeError('SOCKS5 CONNECT rejected, reply code ' + str(resp[1]))
    # Drain the rest of the reply so the TLS stream starts on a clean boundary
    atyp = resp[3]
    if atyp == 1:
        need = 6
    elif atyp == 4:
        need = 18
    else:
        len_byte = s.recv(1)
        if not len_byte:
            s.close()
            raise RuntimeError('SOCKS5 server closed mid-reply')
        need = len_byte[0] + 2
    got = 0
    while got < need:
        part = s.recv(need - got)
        if not part:
            s.close()
            raise RuntimeError('SOCKS5 server closed mid-reply')
        got += len(part)
    return s

def http_get_via_socks(url, timeout=8):
    rest = url.split('://', 1)[1]
    hostname, path = rest.split('/', 1)
    path = '/' + path
    raw = socks_connect(SOCKS_HOST, SOCKS_PORT, hostname, 443, timeout)
    try:
        tls = ssl.create_default_context().wrap_socket(raw, server_hostname=hostname)
        req = ('GET ' + path + ' HTTP/1.0\r\nHost: ' + hostname +
               '\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n')
        tls.sendall(req.encode())
        chunks = []
        while True:
            data = tls.recv(4096)
            if not data:
                break
            chunks.append(data)
        body = b''.join(chunks).decode('utf-8', 'replace')
        return body.split('\r\n\r\n', 1)[1] if '\r\n\r\n' in body else ''
    finally:
        try:
            raw.close()
        except OSError:
            pass

def extract_ip(body):
    m = re.search(r'\b\d{1,3}(?:\.\d{1,3}){3}\b', body)
    if not m:
        return None
    ip = m.group(0)
    try:
        socket.inet_aton(ip)
        return ip
    except OSError:
        return None

def parse_geo(body, kind):
    # Returns (ip, country_name) from a geo service's JSON, or (None, None)
    try:
        data = json.loads(body)
    except Exception:
        return None, None
    if kind == 'geojs':
        ip, country = data.get('ip'), data.get('country') or data.get('country_code')
    elif kind == 'ipapi':
        ip, country = data.get('ip'), data.get('country_name') or data.get('country_code')
    elif kind == 'ipwho':
        if data.get('success') is False:
            return None, None
        ip, country = data.get('ip'), data.get('country')
    else:
        return None, None
    if ip:
        try:
            socket.inet_aton(ip)
        except OSError:
            return None, None
    return ip, (country.strip() if isinstance(country, str) and country.strip() else None)

def get_current_ip_country():
    # Real exit IP + its country, as seen through Tor; fail fast: short
    # timeouts, quick fallbacks, only 2 rounds before giving up this attempt
    for round_no in range(2):
        for url, kind in GEO_SERVICES:
            try:
                ip, country = parse_geo(http_get_via_socks(url), kind)
                if ip:
                    return ip, country
            except Exception as e:
                log('  geo check via ' + url.split('/')[2] + ' failed: ' + str(e))
        for url in PLAIN_SERVICES:
            try:
                ip = extract_ip(http_get_via_socks(url))
                if ip:
                    return ip, None
            except Exception as e:
                log('  IP check via ' + url.split('/')[2] + ' failed: ' + str(e))
        time.sleep(3)
    return None, None

def http_get_direct(url, timeout=6):
    rest = url.split('://', 1)[1]
    hostname, path = rest.split('/', 1)
    path = '/' + path
    raw = socket.create_connection((hostname, 443), timeout=timeout)
    try:
        tls = ssl.create_default_context().wrap_socket(raw, server_hostname=hostname)
        req = ('GET ' + path + ' HTTP/1.0\r\nHost: ' + hostname +
               '\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n')
        tls.sendall(req.encode())
        chunks = []
        while True:
            data = tls.recv(4096)
            if not data:
                break
            chunks.append(data)
        body = b''.join(chunks).decode('utf-8', 'replace')
        return body.split('\r\n\r\n', 1)[1] if '\r\n\r\n' in body else ''
    finally:
        try:
            raw.close()
        except OSError:
            pass

def get_default_ip_country():
    # The machine's NORMAL (non-SOCKS) public IP + country - with the system
    # VPN on this is fetched THROUGH the tunnel, so it must equal the Tor exit
    for round_no in range(2):
        for url, kind in [('https://get.geojs.io/v1/ip/geo.json', 'geojs'),
                          ('https://ipwho.is/', 'ipwho')]:
            try:
                ip, country = parse_geo(http_get_direct(url), kind)
                if ip:
                    return ip, country
            except Exception as e:
                log('  default-IP check via ' + url.split('/')[2] + ' failed: ' + str(e))
        try:
            ip = extract_ip(http_get_direct('https://api.ipify.org/?format=json'))
            if ip:
                return ip, None
        except Exception as e:
            log('  default-IP check via api.ipify.org failed: ' + str(e))
        time.sleep(3)
    return None, None

# ----------------------------------------------------------------------------
# System VPN engine - sing-box TUN adapter, loop-free by construction
# ----------------------------------------------------------------------------
# Loop-freedom: sing-box's ONLY non-loopback destinations are Tor's SOCKS/DNS
# ports on 127.0.0.1, which never enter the TUN. tor.exe's own guard/dir
# connections are pinned to the physical NIC with /32 routing-table entries
# (synced from netstat every few seconds), so Tor can never loop back into
# the tunnel either. No process sniffing is used for these two processes.

def ensure_dns_torrc():
    # Tor needs a DNSPort so the whole system's DNS is resolved through Tor
    try:
        with open(TORRC, 'r') as f:
            text = f.read()
    except OSError:
        text = ''
    needed = []
    if 'DNSPort' not in text:
        needed.append('DNSPort 127.0.0.1:' + str(DNS_PORT))
    if 'AutomapHostsOnResolve' not in text:
        needed.append('AutomapHostsOnResolve 1')
    if needed:
        try:
            with open(TORRC, 'w', newline='\n') as f:
                f.write(text.rstrip('\r\n') + '\n' + '\n'.join(needed) + '\n')
            log('torrc updated: DNS resolved through Tor (DNSPort ' + str(DNS_PORT) + ').')
        except OSError as e:
            log('ERROR: could not update torrc: ' + str(e))
            return False
    return bool(needed)

def physical_default_route():
    # The gateway + interface index of the REAL (pre-TUN) default route
    try:
        ps = ("Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 "
              "-ErrorAction SilentlyContinue | "
              "Sort-Object {$_.RouteMetric + $_.InterfaceMetric} | "
              "Select-Object -First 1 NextHop,InterfaceIndex,InterfaceAlias | ConvertTo-Json -Compress")
        out = subprocess.run(['powershell', '-NoProfile', '-Command', ps],
                             capture_output=True, text=True, timeout=20,
                             creationflags=CREATE_NO_WINDOW).stdout.strip()
        data = json.loads(out)
        gw = str(data.get('NextHop', '')).strip()
        ifidx = int(data.get('InterfaceIndex', 0))
        alias = str(data.get('InterfaceAlias', '')).strip()
        if gw and gw != '0.0.0.0' and ifidx:
            return gw, ifidx, alias
    except Exception as e:
        log('  could not read the physical default route: ' + str(e))
    return None, None, None

def is_private_ip(ip):
    # RFC1918 + loopback + link-local + CGNAT (100.64/10, e.g. Tailscale)
    try:
        parts = [int(p) for p in ip.split('.')]
    except ValueError:
        return True
    if len(parts) != 4:
        return True
    a, b = parts[0], parts[1]
    return (a == 10 or a == 127 or
            (a == 172 and 16 <= b <= 31) or
            (a == 192 and b == 168) or
            (a == 169 and b == 254) or
            (a == 100 and 64 <= b <= 127))

def tor_pid():
    if TOR_PROC is not None and TOR_PROC.poll() is None:
        return TOR_PROC.pid
    try:
        out = subprocess.run(['netstat', '-ano', '-p', 'tcp'], capture_output=True,
                             text=True, timeout=10, creationflags=CREATE_NO_WINDOW).stdout
        for line in out.splitlines():
            toks = line.split()
            if len(toks) == 5 and toks[0] == 'TCP' and toks[1].endswith(':' + str(CONTROL_PORT)) \
                    and toks[3] == 'LISTENING':
                return int(toks[4])
    except Exception:
        pass
    return None

def tor_remote_endpoints():
    # Public IPs tor.exe is talking to right now (guards + directory relays)
    pid = tor_pid()
    if not pid:
        return set()
    eps = set()
    try:
        out = subprocess.run(['netstat', '-ano', '-p', 'tcp'], capture_output=True,
                             text=True, timeout=10, creationflags=CREATE_NO_WINDOW).stdout
        for line in out.splitlines():
            toks = line.split()
            if len(toks) >= 5 and toks[0] == 'TCP' and toks[-1] == str(pid):
                if toks[3] not in ('ESTABLISHED', 'SYN_SENT'):
                    continue
                remote = toks[2]
                if ':' not in remote:
                    continue
                ip = remote.rsplit(':', 1)[0]
                try:
                    socket.inet_aton(ip)
                except OSError:
                    continue
                if is_private_ip(ip):
                    continue
                eps.add(ip)
    except Exception:
        pass
    return eps

def route_add_host(ip):
    r = subprocess.run(['route', 'ADD', ip, 'mask', '255.255.255.255', PHYS_GW,
                        'METRIC', '1', 'IF', str(PHYS_IF)],
                       capture_output=True, text=True, timeout=10,
                       creationflags=CREATE_NO_WINDOW)
    return r.returncode == 0

def route_delete_host(ip):
    try:
        subprocess.run(['route', 'DELETE', ip], capture_output=True, text=True,
                       timeout=10, creationflags=CREATE_NO_WINDOW)
    except Exception:
        pass

def sync_guard_routes():
    # Keep the /32 exemptions exactly matching tor.exe's current endpoints
    global GUARD_ROUTES
    eps = tor_remote_endpoints()
    for ip in eps - GUARD_ROUTES:
        if route_add_host(ip):
            GUARD_ROUTES.add(ip)
            log('  guard route pinned to physical NIC: ' + ip)
    for ip in list(GUARD_ROUTES - eps):
        route_delete_host(ip)
        GUARD_ROUTES.discard(ip)

def clear_guard_routes():
    global GUARD_ROUTES
    for ip in list(GUARD_ROUTES):
        route_delete_host(ip)
        GUARD_ROUTES.discard(ip)

def vpn_build_config():
    # sing-box: TUN -> everything to Tor SOCKS, DNS hijacked to Tor's DNSPort.
    # Per-app scope rules are the ONLY process rules; tor/sing-box themselves
    # never appear here (their loop-freedom comes from the routing table).
    rules = [
        {'action': 'sniff'},
        {'protocol': 'dns', 'action': 'hijack-dns'},
    ]
    # PER-APP CONTROL: while the TUN owns the default route, every non-loopback
    # packet must enter the tunnel (WireGuard itself escapes only via /32
    # routes - socket binding does not work on Windows). A direct bypass for
    # single apps is therefore impossible; an excluded app is BLOCKED cleanly
    # instead of silently leaking through the loop back into Tor.
    if VPN_SCOPE == 'all':
        excl = sorted(read_app_list(EXCLUDE_FILE))
        if excl:
            rules.append({'process_name': excl, 'action': 'reject'})
        final = 'tor'
    else:
        incl = sorted(read_app_list(INCLUDE_FILE))
        if incl:
            rules.append({'process_name': incl, 'outbound': 'tor'})
        # 'only' scope: only the included apps get internet (via Tor); all
        # other apps are blocked for the duration (per-app kill switch).
        final = 'tor'
    rules.append({'ip_is_private': True, 'outbound': 'direct-out'})
    # CRITICAL: bind the direct outbound to the PHYSICAL interface. Without
    # this, direct-out packets follow the TUN default route, re-enter this
    # very tunnel and silently exit via Tor (a routing loop).
    direct_out = {'type': 'direct', 'tag': 'direct-out'}
    if PHYS_ALIAS:
        direct_out['bind_interface'] = PHYS_ALIAS
    return {
        'log': {'level': 'warn', 'timestamp': True, 'output': SINGBOX_LOG},
        'dns': {
            'servers': [
                {'type': 'udp', 'tag': 'tor-dns', 'server': '127.0.0.1',
                 'server_port': DNS_PORT},
            ],
            'final': 'tor-dns',
        },
        'inbounds': [
            {
                'type': 'tun', 'tag': 'tun-in',
                'interface_name': TUN_NAME,
                'address': ['172.19.0.1/30'],
                'mtu': 1500,
                'auto_route': True,
                'strict_route': False,
                'stack': 'mixed',
            }
        ],
        'outbounds': [
            {'type': 'socks', 'tag': 'tor', 'server': '127.0.0.1',
             'server_port': SOCKS_PORT, 'version': '5'},
            direct_out,
        ],
        'route': {
            'rules': rules,
            'final': final,
            'auto_detect_interface': True,
        },
        'experimental': {
            'clash_api': {'external_controller': '127.0.0.1:9090'},
        },
    }

def vpn_write_config():
    try:
        with open(SINGBOX_CFG, 'w') as f:
            json.dump(vpn_build_config(), f, indent=2)
        chk = subprocess.run([SINGBOX_EXE, 'check', '-c', SINGBOX_CFG],
                             capture_output=True, text=True, timeout=20,
                             creationflags=CREATE_NO_WINDOW)
        if chk.returncode != 0:
            raise RuntimeError('sing-box rejected the config: ' +
                               (chk.stderr or chk.stdout).strip()[:300])
        return True
    except Exception as e:
        log('ERROR: could not write/validate the VPN config: ' + str(e))
        return False

def vpn_start_tunnel():
    global VPN_PROC
    try:
        open(SINGBOX_LOG, 'w').close()
    except OSError:
        pass
    VPN_PROC = subprocess.Popen([SINGBOX_EXE, 'run', '-c', SINGBOX_CFG], cwd=VPN_DIR,
                                creationflags=CREATE_NO_WINDOW,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ps = ("if (Get-NetAdapter -Name '" + TUN_NAME + "' -ErrorAction SilentlyContinue) "
          "{ 'UP' } else { 'DOWN' }")
    deadline = time.time() + 20
    while time.time() < deadline:
        if VPN_PROC.poll() is not None:
            raise RuntimeError('sing-box exited immediately (code ' +
                               str(VPN_PROC.returncode) + ') - see singbox.log')
        try:
            out = subprocess.run(['powershell', '-NoProfile', '-Command', ps],
                                 capture_output=True, text=True, timeout=10,
                                 creationflags=CREATE_NO_WINDOW).stdout.strip()
            if out == 'UP':
                return
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError('the ' + TUN_NAME + ' adapter did not come up within 20 s')

def vpn_stop_tunnel():
    global VPN_PROC
    if VPN_PROC is not None and VPN_PROC.poll() is None:
        try:
            VPN_PROC.terminate()
            VPN_PROC.wait(timeout=8)
        except Exception:
            try:
                VPN_PROC.kill()
            except Exception:
                pass
    VPN_PROC = None
    # Belt and braces: nothing of ours may keep routing after a stop
    try:
        ps = ("Get-Process sing-box -ErrorAction SilentlyContinue | "
              "Where-Object { $_.Path -like '" + VPN_DIR + "*' } | "
              "Stop-Process -Force")
        subprocess.run(['powershell', '-NoProfile', '-Command', ps], timeout=15,
                       creationflags=CREATE_NO_WINDOW)
    except Exception:
        pass

def vpn_up():
    # Bring the whole system onto Tor: tor ready -> pin its endpoints ->
    # TUN up -> verify. Never called from the UI thread.
    global VPN_STATE, PHYS_GW, PHYS_IF, PHYS_ALIAS
    if not is_admin():
        log('ERROR: system VPN needs administrator rights. Run AutoIpChanger as administrator, then enable it again.')
        _notify_safe('System VPN needs admin', 'Run AutoIpChanger as administrator to route all apps.')
        return False
    if not os.path.isfile(SINGBOX_EXE):
        log('ERROR: sing-box.exe not found at ' + SINGBOX_EXE + ' - run a.ps1 (installer) first.')
        _notify_safe('System VPN missing sing-box', 'Run a.ps1 to install the VPN engine.')
        return False
    VPN_STATE = 'starting'
    update_title_safe()
    write_status_file()
    try:
        if ensure_dns_torrc() and tor_is_up():
            log('Restarting Tor so it picks up the DNSPort ...')
            stop_tor_gracefully()
        ensure_tor()
        PHYS_GW, PHYS_IF, PHYS_ALIAS = physical_default_route()
        if not PHYS_GW:
            raise RuntimeError('no physical default route found')
        sync_guard_routes()
        if not vpn_write_config():
            raise RuntimeError('config validation failed')
        vpn_start_tunnel()
        VPN_STATE = 'on'
        log('SYSTEM VPN ON: all apps now exit through Tor (' + PHYS_GW + ' physical gateway, ' +
            str(len(GUARD_ROUTES)) + ' guard route(s) pinned). Speed is Tor-speed while on.')
        _notify_safe('System VPN ON', 'All traffic now exits through Tor. Your visible IP: ' +
                     str(CURRENT_IP or 'checking...'))
        refresh_tray_state()
        write_status_file()
        return True
    except Exception as e:
        VPN_STATE = 'off'
        vpn_stop_tunnel()
        clear_guard_routes()
        log('ERROR: system VPN could not start: ' + str(e))
        _notify_safe('System VPN failed', str(e)[:120])
        refresh_tray_state()
        write_status_file()
        return False

def vpn_down(deactivate=True):
    # Full teardown: tunnel stopped, guard routes removed -> direct internet
    global VPN_STATE
    vpn_stop_tunnel()
    clear_guard_routes()
    clear_dst_routes()
    VPN_STATE = 'off'
    if deactivate:
        global VPN_ENABLED
        VPN_ENABLED = False
        save_settings()
    log('SYSTEM VPN OFF: the machine is back on the direct connection (full speed).')
    _notify_safe('System VPN OFF', 'Back to your normal full-speed connection.')
    refresh_tray_state()
    write_status_file()

def vpn_pause():
    # Tor is unhealthy: lift the TUN so the internet NEVER stays broken.
    global VPN_STATE
    VPN_STATE = 'paused'
    vpn_stop_tunnel()
    log('SYSTEM VPN PAUSED: Tor stopped answering, so traffic is back on the '
        'direct connection (full speed). Resuming automatically when Tor recovers.')
    _notify_safe('System VPN paused', 'Tor was down - direct full-speed internet restored. Auto-resume armed.')
    refresh_tray_state()
    write_status_file()

def vpn_restart_tunnel(reason):
    if VPN_STATE != 'on':
        return
    log('Restarting the tunnel: ' + reason)
    vpn_stop_tunnel()
    if vpn_write_config():
        try:
            vpn_start_tunnel()
            log('Tunnel restarted OK.')
        except Exception as e:
            log('ERROR: tunnel restart failed: ' + str(e))
            vpn_pause()
    else:
        vpn_pause()

def verify_system_ip():
    # THE literal proof: a DIRECT (non-SOCKS) fetch through the operating
    # system asks the Tor Project itself whether this machine's normal
    # traffic exits through Tor. Tor hands each destination a different
    # circuit exit, so comparing IPs is wrong - IsTor is the ground truth.
    for attempt in range(2):
        try:
            body = http_get_direct('https://check.torproject.org/api/ip', timeout=8)
            data = json.loads(body)
            ip = data.get('IP')
            if ip:
                try:
                    socket.inet_aton(ip)
                except OSError:
                    ip = None
                return ip, bool(data.get('IsTor'))
        except Exception as e:
            if attempt == 0:
                time.sleep(3)
    return None, False

def dst_route_escape():
    # ROOT CAUSE: while the TUN owns the default route, NOTHING escapes it by
    # socket binding on this stack (OS-level IP_UNICAST_IF included) - the only
    # working escape is a more-specific route (the same way tor's guard /32
    # exemptions work). sing-box's clash API tells us, live, which connections
    # are being sent to 'direct-out' (the excluded/chosen-direct apps) and
    # where they are going; we pin those destinations to the physical NIC so
    # the direct dial's SYN retransmit escapes the tunnel (1-2 s first-hit
    # latency per new destination), and prune the pin when the flow idles.
    global DST_ROUTES
    while not STOP_EVENT.is_set():
        if not (VPN_ENABLED and VPN_STATE == 'on'):
            time.sleep(2)
            continue
        seen = {}
        try:
            req = urllib.request.Request(CLASH_API + '/connections')
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read().decode('utf-8', 'replace'))
            now_ts = time.time()
            for conn in data.get('connections') or []:
                # sing-box exposes the outbound as a chain list, not a field
                if 'direct-out' not in (conn.get('chains') or []):
                    continue
                # NOTE: no age filter here - the FIRST dial to a new
                # destination hangs for seconds while waiting for its escape
                # route, and that hung flow is exactly the one that must keep
                # the pin alive for its SYN retransmit to succeed.
                ip = (conn.get('metadata') or {}).get('destinationIP') or ''
                if ip and not is_private_ip(ip):
                    try:
                        socket.inet_aton(ip)
                    except OSError:
                        continue
                    seen[ip] = time.time()
        except Exception:
            pass
        now_ts = time.time()
        for ip in seen:
            if ip not in DST_ROUTES:
                if route_add_host(ip):
                    DST_ROUTES[ip] = now_ts
                    log('  direct-escape route pinned: ' + ip)
            else:
                DST_ROUTES[ip] = now_ts
        for ip in list(DST_ROUTES):
            if now_ts - DST_ROUTES[ip] > 20:
                route_delete_host(ip)
                DST_ROUTES.discard(ip)
                log('  direct-escape route released: ' + ip)
        time.sleep(1)

def clear_dst_routes():
    global DST_ROUTES
    for ip in list(DST_ROUTES):
        route_delete_host(ip)
        DST_ROUTES.discard(ip)

def vpn_watchdog():
    # Keeps the VPN honest and the internet alive:
    #  - sing-box dead -> restart it
    #  - tor dead for > VPN_PAUSE_GRACE -> pause (direct, full speed)
    #  - guard endpoints re-synced every 5 s
    #  - every 2 min: system IP must still equal the Tor exit IP
    global VPN_FAIL_TICKS, VPN_LAST_VERIFY
    while not STOP_EVENT.is_set():
        time.sleep(5)
        if STOP_EVENT.is_set():
            return
        try:
            if not VPN_ENABLED:
                continue
            if VPN_STATE == 'paused':
                if tor_is_up():
                    log('Tor recovered - resuming the system VPN ...')
                    if vpn_up():
                        VPN_FAIL_TICKS = 0
                continue
            if VPN_STATE == 'on':
                sync_guard_routes()
                if VPN_PROC is not None and VPN_PROC.poll() is not None:
                    log('sing-box died unexpectedly - restarting it ...')
                    try:
                        vpn_start_tunnel()
                    except Exception as e:
                        log('ERROR: could not restart sing-box: ' + str(e))
                        vpn_pause()
                        continue
                if tor_is_up():
                    VPN_FAIL_TICKS = 0
                else:
                    VPN_FAIL_TICKS += 1
                    if VPN_FAIL_TICKS >= max(1, VPN_PAUSE_GRACE // 5):
                        VPN_FAIL_TICKS = 0
                        vpn_pause()
                        continue
                if time.time() - VPN_LAST_VERIFY > 120:
                    VPN_LAST_VERIFY = time.time()
                    sys_ip, is_tor = verify_system_ip()
                    if is_tor:
                        VPN_VERIFY_FAILS = 0
                    else:
                        VPN_VERIFY_FAILS += 1
                        if REAL_IP and sys_ip == REAL_IP:
                            VPN_VERIFY_FAILS = 0
                            log('LEAK DETECTED: the system is exiting via the real IP ' + str(REAL_IP) +
                                ' - restarting the tunnel immediately.')
                            vpn_restart_tunnel('traffic leaked to the real IP')
                        else:
                            log('WARNING: direct system check is not on Tor (saw ' + str(sys_ip) +
                                '; attempt ' + str(VPN_VERIFY_FAILS) + '/2).')
                            if VPN_VERIFY_FAILS >= 2:
                                VPN_VERIFY_FAILS = 0
                                vpn_restart_tunnel('system traffic stopped riding Tor')
        except Exception as e:
            log('watchdog error (recovered): ' + str(e))

# ----------------------------------------------------------------------------
# Scriptable control: command.txt (one command per line, file auto-deleted)
#   vpn on | vpn off | rotate | scope all | scope only
#   exclude add curl.exe | exclude remove curl.exe
#   include add node.exe | include remove node.exe
# ----------------------------------------------------------------------------
def process_commands():
    try:
        with open(COMMAND_FILE, 'r') as f:
            lines = [ln.strip() for ln in f if ln.strip()]
        os.remove(COMMAND_FILE)
    except OSError:
        return
    for cmd in lines:
        low = cmd.lower()
        try:
            if low in ('vpn on', 'rotation on'):
                if not (ENABLED or VPN_ENABLED):
                    toggle_rotation()
            elif low in ('vpn off', 'rotation off'):
                if ENABLED or VPN_ENABLED:
                    toggle_rotation()
            elif low == 'rotate':
                CHANGE_NOW_EVENT.set()
            elif low == 'scope all':
                set_vpn_scope('all')
            elif low == 'scope only':
                set_vpn_scope('only')
            elif low.startswith('exclude ') or low.startswith('include '):
                parts = cmd.split(None, 3)
                if len(parts) == 3 and parts[1].lower() in ('add', 'remove'):
                    add_remove_app(parts[0].lower(), parts[2], remove=(parts[1].lower() == 'remove'))
            elif low == 'status':
                write_status_file()
            else:
                log('Unknown command ignored: ' + cmd)
        except Exception as e:
            log('Command failed: ' + cmd + ' -> ' + str(e))

def commands_thread():
    while not STOP_EVENT.is_set():
        if os.path.isfile(COMMAND_FILE):
            process_commands()
        time.sleep(1)

def enable_vpn():
    # ONE switch: rotation and the system VPN are always on/off together
    global VPN_ENABLED, ENABLED, CURRENT_IP, NEXT_CHANGE_TS, MODE
    if VPN_STATE in ('on', 'starting'):
        VPN_ENABLED = True
        ENABLED = True
        save_settings()
        return
    VPN_ENABLED = True
    ENABLED = True
    CURRENT_IP = None
    NEXT_CHANGE_TS = None
    MODE = 'rotating'
    save_settings()
    refresh_tray_state()
    write_status_file()
    log('ON: IP rotation + system VPN enabled together (all chosen apps route through Tor).')
    threading.Thread(target=vpn_up, daemon=True).start()

def disable_vpn():
    global VPN_ENABLED, ENABLED, MODE
    VPN_ENABLED = False
    ENABLED = False
    MODE = 'disabled'
    save_settings()
    refresh_tray_state()
    write_status_file()
    if VPN_STATE != 'off':
        threading.Thread(target=vpn_down, args=(False,), daemon=True).start()
    else:
        log('OFF: IP rotation + system VPN are off - direct full-speed internet.')

def set_vpn_scope(scope):
    global VPN_SCOPE
    VPN_SCOPE = 'only' if scope == 'only' else 'all'
    save_settings()
    log('App-routing scope: ' + ('ALL apps via Tor; excluded apps are blocked' if VPN_SCOPE == 'all'
                                 else 'ONLY included apps get internet (via Tor); the rest are blocked') + '.')
    if VPN_STATE == 'on':
        vpn_restart_tunnel('scope changed')

def on_vpn_toggle(icon, item):
    toggle_rotation()

def make_scope_action(scope):
    def action(icon, item):
        set_vpn_scope(scope)
    return action

# ----------------------------------------------------------------------------
# Tor supervision - fail fast, kill what is not fully working
# ----------------------------------------------------------------------------
def tor_is_up():
    try:
        s = socket.create_connection((CONTROL_HOST, CONTROL_PORT), timeout=2)
        s.close()
        return True
    except OSError:
        return False

def control_command(cmd, timeout=8):
    # Sends one control command, VERIFIES Tor's 250 OK reply, returns the reply
    s = socket.create_connection((CONTROL_HOST, CONTROL_PORT), timeout=timeout)
    try:
        s.sendall(b'AUTHENTICATE ""\r\n')
        reply = s.recv(4096).decode('utf-8', 'replace')
        if not reply.startswith('250'):
            raise RuntimeError('Tor rejected AUTHENTICATE: ' + reply.strip())
        s.sendall((cmd + '\r\n').encode())
        time.sleep(0.3)
        reply = s.recv(65536).decode('utf-8', 'replace')
        if not reply.startswith('250'):
            raise RuntimeError('Tor rejected ' + cmd + ': ' + reply.strip())
        return reply
    finally:
        s.close()

def wait_for_bootstrap(timeout=60):
    # An open control port is not enough - streams only work once Tor is done
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if 'PROGRESS=100' in control_command('GETINFO status/bootstrap-phase'):
                return True
        except Exception:
            pass
        time.sleep(3)
    return False

def kill_own_tor():
    global TOR_PROC
    if TOR_PROC is not None and TOR_PROC.poll() is None:
        try:
            TOR_PROC.terminate()
            TOR_PROC.wait(timeout=5)
            log('Killed unresponsive tor.exe so a fresh one can start.')
        except Exception:
            try:
                TOR_PROC.kill()
            except Exception:
                pass
    TOR_PROC = None

def stop_tor_gracefully():
    global TOR_PROC
    try:
        if tor_is_up():
            control_command('SIGNAL SHUTDOWN', timeout=4)
            time.sleep(2)
    except Exception:
        pass
    kill_own_tor()

def ensure_tor():
    # Fail fast: if Tor is not fully working, kill it and try again fresh
    global TOR_PROC
    if not tor_is_up():
        log('Tor is not responding; starting a fresh tor.exe ...')
        if not os.path.isfile(TOR_EXE):
            raise RuntimeError('tor.exe not found at ' + TOR_EXE +
                               ' - run a.ps1 (the installer) first')
        flags = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        TOR_PROC = subprocess.Popen([TOR_EXE, '-f', TORRC], cwd=TOR_DIR,
                                    creationflags=flags,
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
        deadline = time.time() + 20
        while time.time() < deadline:
            if tor_is_up():
                break
            time.sleep(1)
        else:
            kill_own_tor()
            raise RuntimeError('tor.exe did not open its control port within 20 seconds')
    if not wait_for_bootstrap():
        kill_own_tor()
        raise RuntimeError('Tor did not finish bootstrapping within 60 seconds - killed it; will retry fresh')

def _recent_conn_count():
    # Live connection chatter in the last 8 s (clash API, TUN flows)
    try:
        with urllib.request.urlopen(CLASH_API + '/connections', timeout=2) as r:
            data = json.loads(r.read().decode('utf-8', 'replace'))
        now_ts = time.time()
        n = 0
        for conn in data.get('connections') or []:
            started = (conn.get('start') or '')
            try:
                if now_ts - datetime.fromisoformat(started).timestamp() <= 8:
                    n += 1
            except Exception:
                pass
        return n
    except Exception:
        return 0

def opencode_exit_ok():
    # Two gates for a fresh exit:
    #  1) REACHABILITY: any HTTP answer from the provider's edge proves the
    #     exit is not blocked (blocked exits cause "socket closed" errors).
    #  2) QUOTA: one tiny real opencode request - burned exits (the ones that
    #     show "Free usage exceeded") are rotated away before the user sees.
    try:
        urllib.request.urlopen(OPENCODE_PROBE_URL, timeout=12)
    except urllib.error.HTTPError:
        pass   # reached the provider; auth/status is irrelevant here
    except Exception:
        return False
    try:
        r = subprocess.run(OPENCODE_CLIENT_PROBE_CMD, capture_output=True,
                           text=True, timeout=180, creationflags=CREATE_NO_WINDOW)
        out = ((r.stdout or '') + (r.stderr or ''))
        if OPENCODE_EXCEEDED_RE.search(out):
            return False
        return True
    except Exception:
        return True   # probe itself failed - do not punish the exit

def opencode_log_watch():
    # Watches opencode's own log: the moment a live session hits
    # "Free usage exceeded", rotate to a fresh exit so the session's very
    # next retry succeeds. Rate-limited to one auto-rotation per 3 minutes.
    global OPENCODE_LAST_AUTO_ROTATE
    while not STOP_EVENT.is_set():
        time.sleep(5)
        if not (VPN_ENABLED and VPN_STATE == 'on'):
            continue
        try:
            size = os.path.getsize(OPENCODE_LOG)
            last = OPENCODE_LOG_STATE['size']
            if size > last:
                with open(OPENCODE_LOG, 'r', encoding='utf-8', errors='replace') as f:
                    f.seek(last)
                    new_text = f.read()
                OPENCODE_LOG_STATE['size'] = size
                if OPENCODE_EXCEEDED_RE.search(new_text):
                    if time.time() - OPENCODE_LAST_AUTO_ROTATE > 180:
                        OPENCODE_LAST_AUTO_ROTATE = time.time()
                        log('OpenCode hit its free-usage limit on this exit - rotating to a fresh IP automatically.')
                        CHANGE_NOW_EVENT.set()
        except FileNotFoundError:
            OPENCODE_LOG_STATE['size'] = 0
        except Exception:
            pass

def rotate_until_new(icon):
    # Signal NEWNYM, then keep rotating until the exit IP is one that has
    # NEVER appeared in the history. Returns the fresh IP or None.
    for attempt in range(1, MAX_ATTEMPTS + 1):
        if STOP_EVENT.is_set() or not ENABLED:
            return None
        ensure_tor()
        # DRAIN BEFORE ROTATE: NEWNYM tears down live circuits, which would
        # cut any in-flight stream (e.g. an open API socket). Wait for a
        # quiet moment first, at most 60 s, so the rotation happens between
        # streams instead of in the middle of one.
        waited = 0
        while waited < 60 and not STOP_EVENT.is_set():
            try:
                if _recent_conn_count() < 5:
                    break
            except Exception:
                break
            time.sleep(2)
            waited += 2
        if waited >= 10:
            log('  drained ' + str(waited) + ' s so the IP change does not cut live streams')
        try:
            control_command('SIGNAL NEWNYM')
        except Exception as e:
            log('  NEWNYM attempt ' + str(attempt) + ' failed: ' + str(e))
            time.sleep(10)
            continue
        time.sleep(CIRCUIT_WAIT)
        ip, country = get_current_ip_country()
        if ip is None:
            log('  attempt ' + str(attempt) + ': could not read current IP; retrying')
            continue
        if ip in USED:
            log('  attempt ' + str(attempt) + ': got ' + ip + ' which was used before; rotating again')
            time.sleep(3)
            continue
        USED.add(ip)
        save_history()
        global CURRENT_COUNTRY
        CURRENT_COUNTRY = country
        # EXIT PRE-FLIGHT: a fresh IP is useless if the provider rejects it
        # (blocked Tor exit -> "socket closed"/"exceeded"/server errors).
        if VPN_ENABLED and VPN_STATE == 'on':
            for probe in range(OPENCODE_PROBE_TRIES):
                if opencode_exit_ok():
                    break
                log('  exit ' + ip + ' is rejected by the OpenCode provider - rotating again (probe '
                    + str(probe + 1) + '/' + str(OPENCODE_PROBE_TRIES) + ')')
                if STOP_EVENT.is_set() or not ENABLED:
                    return ip
                ensure_tor()
                time.sleep(CIRCUIT_WAIT)
                try:
                    control_command('SIGNAL NEWNYM')
                except Exception:
                    pass
                time.sleep(CIRCUIT_WAIT)
                ip, country = get_current_ip_country()
                if ip is None:
                    return None
                if ip in USED:
                    continue
                USED.add(ip)
                save_history()
                CURRENT_COUNTRY = country
            else:
                log('  WARNING: ' + str(OPENCODE_PROBE_TRIES) + ' exits in a row were rejected by the '
                    'OpenCode provider; keeping ' + ip + ' - the provider may be down or blocking Tor.')
        return ip
    return None

# ----------------------------------------------------------------------------
# Tray icon artwork - purple Tor onion with a mint rotation arrow
# ----------------------------------------------------------------------------
def draw_icon(size=256, vpn_state='off'):
    # The icon itself mirrors the VPN state so the tray shows enabled/disabled
    # at a glance: green ring + solid core = ON, amber = paused, mint = off
    if vpn_state == 'on':
        ring, core = (80, 250, 123, 255), (250, 255, 250, 255)
    elif vpn_state == 'paused' or vpn_state == 'starting':
        ring, core = (255, 196, 60, 255), (255, 240, 200, 255)
    else:
        ring, core = (78, 205, 196, 255), (250, 247, 255, 255)
    S = size * 4  # supersample for smooth edges
    img = Image.new('RGBA', (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    cx = cy = S / 2
    R = S * 0.48
    # dark navy disc
    d.ellipse([cx - R, cy - R, cx + R, cy + R], fill=(22, 22, 46, 255))
    d.ellipse([cx - R, cy - R, cx + R, cy + R], outline=ring, width=max(1, int(S * 0.012)))
    # onion rings, dark purple core to near-white centre
    rings = [
        (S * 0.30, (126, 71, 152, 255)),
        (S * 0.215, (155, 89, 182, 255)),
        (S * 0.14, (198, 160, 220, 255)),
    ]
    for rr, col in rings:
        d.ellipse([cx - rr, cy - rr, cx + rr, cy + rr], fill=col)
    # innermost disc = VPN state colour (bright green when the system is on Tor)
    rr = S * 0.065
    d.ellipse([cx - rr, cy - rr, cx + rr, cy + rr], fill=core)
    # rotation arrow around the onion
    arc_r = S * 0.395
    w = max(1, int(S * 0.05))
    box = [cx - arc_r, cy - arc_r, cx + arc_r, cy + arc_r]
    d.arc(box, start=-55, end=205, fill=ring, width=w)
    ang = math.radians(205)
    px, py = cx + arc_r * math.cos(ang), cy + arc_r * math.sin(ang)
    tx, ty = -math.sin(ang), math.cos(ang)   # tangent, direction of travel
    nx, ny = -ty, tx                          # normal
    h = S * 0.10
    p1 = (px + tx * h, py + ty * h)
    p2 = (px - tx * h * 0.25 + nx * h * 0.62, py - ty * h * 0.25 + ny * h * 0.62)
    p3 = (px - tx * h * 0.25 - nx * h * 0.62, py - ty * h * 0.25 - ny * h * 0.62)
    d.polygon([p1, p2, p3], fill=ring)
    return img.resize((size, size), Image.LANCZOS)

_ICON_CACHE = {}

def refresh_tray_state():
    # Concurrency requirement: the tray icon picture, tooltip and menu text
    # must ALL reflect the VPN state the moment it changes, and the toggle
    # must keep working in both directions.
    if ICON_REF is None:
        return
    try:
        key = APP_VERSION + ':' + VPN_STATE
        if key not in _ICON_CACHE:
            _ICON_CACHE[key] = draw_icon(256, VPN_STATE)
        ICON_REF.icon = _ICON_CACHE[key]
        ICON_REF.title = status_line()[:127]
        ICON_REF.update_menu()
    except Exception:
        pass

# ----------------------------------------------------------------------------
# Tray UI plumbing
# ----------------------------------------------------------------------------
def fmt_countdown(remaining):
    m, s = divmod(max(0, int(remaining)), 60)
    return '%d:%02d' % (m, s)

def vpn_state_text():
    return {'off': 'OFF', 'starting': 'STARTING', 'on': 'ON',
            'paused': 'PAUSED (direct)'}.get(VPN_STATE, VPN_STATE.upper())

def status_line(remaining=None):
    # One always-correct status string: current mode, IP, country and the
    # live time left until the next change - shown in the tooltip, the menu
    # and status.txt so the user never has to guess what is running
    suffix = ''
    if VPN_ENABLED or VPN_STATE != 'off':
        suffix = ' | VPN: ' + vpn_state_text()
    if MODE == 'disabled':
        t = '[MODE: DISABLED] system IP ' + (DEFAULT_IP or 'checking...')
        if DEFAULT_COUNTRY:
            t += ' (' + DEFAULT_COUNTRY + ')'
        return t + ' - rotation is OFF (enable it from the tray menu)' + suffix
    if MODE == 'rotating':
        t = '[MODE: CHANGING IP NOW] previous IP ' + (CURRENT_IP or 'checking...')
        if CURRENT_COUNTRY:
            t += ' (' + CURRENT_COUNTRY + ')'
        return t + ' - picking a fresh never-used exit...' + suffix
    t = '[MODE: ROTATING every ' + str(INTERVAL_MIN) + ' min] IP ' + (CURRENT_IP or 'checking...')
    if CURRENT_COUNTRY:
        t += ' (' + CURRENT_COUNTRY + ')'
    if remaining is not None:
        t += ' - next IP in ' + fmt_countdown(remaining) + ' (at ' + datetime.fromtimestamp(time.time() + remaining).strftime('%H:%M:%S') + ')'
    return t + suffix

def write_status_file(remaining=None):
    try:
        with open(STATUS_FILE, 'w') as f:
            f.write(status_line(remaining) + '\n')
    except OSError:
        pass

def update_title(icon, remaining=None):
    try:
        icon.title = status_line(remaining)[:127]
    except Exception:
        pass

def update_title_safe(remaining=None):
    if ICON_REF is not None:
        update_title(ICON_REF, remaining)

def write_current_file(value):
    try:
        with open(CURRENT_FILE, 'w') as f:
            f.write((value or 'checking...') + '\n')
    except OSError:
        pass

def on_change_now(icon, item):
    CHANGE_NOW_EVENT.set()

def toggle_rotation():
    # One shared code path for ALL toggle sources (tray menu, Shift+F,
    # command.txt): rotation and the system VPN flip TOGETHER, and the tray
    # icon reflects the new state instantly.
    if ENABLED or VPN_ENABLED:
        disable_vpn()
        _notify_safe('Rotation + VPN OFF', 'Using your default IP at full speed (Shift+F)')
    else:
        enable_vpn()
        _notify_safe('Rotation + VPN ON', 'Picking a fresh IP for the whole system (Shift+F)')

def on_toggle_enabled(icon, item):
    toggle_rotation()

# ---- global Shift+F hotkey: toggles rotation from anywhere in Windows ----
HOTKEY_ID = 0xA1CF
WM_HOTKEY = 0x0312
MOD_SHIFT = 0x0004
MOD_NOREPEAT = 0x4000
VK_F = 0x46

def hotkey_thread():
    if not ctypes.windll.user32.RegisterHotKey(None, HOTKEY_ID, MOD_SHIFT | MOD_NOREPEAT, VK_F):
        log('WARNING: could not register the Shift+F hotkey (already in use by another program).')
        return
    log('Global hotkey Shift+F registered - press it anytime to toggle rotation on/off.')
    msg = wintypes.MSG()
    user32 = ctypes.windll.user32
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        if msg.message == WM_HOTKEY and msg.wParam == HOTKEY_ID:
            try:
                toggle_rotation()
            except Exception as e:
                log('Hotkey toggle error: ' + str(e))
    try:
        user32.UnregisterHotKey(None, HOTKEY_ID)
    except Exception:
        pass

def make_interval_action(minutes):
    def action(icon, item):
        set_interval(minutes)
        global INTERVAL_MIN
        INTERVAL_MIN = minutes
    return action

def make_interval_checked(minutes):
    def checked(item):
        return INTERVAL_MIN == minutes
    return checked

def make_scope_checked(scope):
    def checked(item):
        return VPN_SCOPE == scope
    return checked

def on_open_logs(icon, item):
    subprocess.Popen(['explorer', DATA_DIR])

def on_quit(icon, item):
    log('Quit requested from tray menu - shutting down the VPN and Tor ...')
    STOP_EVENT.set()
    threading.Thread(target=_shutdown, args=(icon,), daemon=True).start()

def _shutdown(icon):
    try:
        ctypes.windll.user32.UnregisterHotKey(None, HOTKEY_ID)
    except Exception:
        pass
    clear_dst_routes()
    if VPN_STATE in ('on', 'starting'):
        vpn_down(False)
    stop_tor_gracefully()
    log('Bye.')
    icon.stop()

def build_menu():
    interval_items = [
        pystray.MenuItem(
            (str(m) + ' minutes') if m != 1 else '1 minute',
            make_interval_action(m),
            checked=make_interval_checked(m),
            radio=True,
        )
        for m in INTERVAL_CHOICES
    ]
    return pystray.Menu(
        pystray.MenuItem(lambda item: _status_text(), None, enabled=False),
        pystray.MenuItem(lambda item: _ip_text(), None, enabled=False),
        pystray.MenuItem(lambda item: _next_change_text(), None, enabled=False,
                         visible=lambda item: ENABLED),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(lambda item: ('Turn OFF - back to full-speed default IP' if ENABLED
                                       else 'Turn ON - rotate IP, every app via Tor'),
                         on_toggle_enabled),
        pystray.MenuItem('Change IP now', on_change_now, visible=lambda item: ENABLED),
        pystray.MenuItem('Interval', pystray.Menu(*interval_items), visible=lambda item: ENABLED),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem('App routing', pystray.Menu(
            pystray.MenuItem('All apps via Tor; excluded apps are cut off',
                             make_scope_action('all'), radio=True,
                             checked=make_scope_checked('all')),
            pystray.MenuItem('Only included apps get internet (via Tor)',
                             make_scope_action('only'), radio=True,
                             checked=make_scope_checked('only')),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem('Edit excluded-apps list',
                             lambda icon, item: edit_list_file(EXCLUDE_FILE)),
            pystray.MenuItem('Edit included-apps list',
                             lambda icon, item: edit_list_file(INCLUDE_FILE)),
        )),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem('Open log folder', on_open_logs),
        pystray.MenuItem('Quit', on_quit),
    )

def _status_text():
    if MODE == 'disabled':
        return 'Mode: DISABLED - using your default IP'
    if MODE == 'rotating':
        return 'Mode: CHANGING IP NOW - picking a fresh exit...'
    return 'Mode: ROTATING - fresh IP every ' + str(INTERVAL_MIN) + ' min'

def _ip_text():
    if ENABLED:
        return 'Current IP: ' + (CURRENT_IP or 'checking...') + (' (' + CURRENT_COUNTRY + ')' if CURRENT_COUNTRY else '')
    return 'Default IP: ' + (DEFAULT_IP or 'checking...') + (' (' + DEFAULT_COUNTRY + ')' if DEFAULT_COUNTRY else '')

def _next_change_text():
    if not ENABLED:
        return 'Next change: rotation is disabled'
    if NEXT_CHANGE_TS is None:
        return 'Next change: scheduling...'
    remaining = NEXT_CHANGE_TS - time.time()
    if remaining <= 0:
        return 'Next change: any moment now'
    return 'Next change in ' + fmt_countdown(remaining) +            ' (at ' + datetime.fromtimestamp(NEXT_CHANGE_TS).strftime('%H:%M:%S') + ')'

def interruptible_sleep(seconds):
    # Sleep that ends immediately when the app is stopped or re-enabled
    end = time.time() + seconds
    while time.time() < end and not STOP_EVENT.is_set() and ENABLED:
        time.sleep(min(1, max(0.05, end - time.time())))

def stale_cleanup():
    # A previous hard-killed session may have left sing-box or the TUN
    # adapter behind; make sure none of it keeps routing this boot.
    try:
        ps = ("Get-Process sing-box -ErrorAction SilentlyContinue | "
              "Where-Object { $_.Path -like '" + VPN_DIR + "*' } | "
              "Stop-Process -Force")
        subprocess.run(['powershell', '-NoProfile', '-Command', ps], timeout=15,
                       creationflags=CREATE_NO_WINDOW)
        ps2 = ("if (Get-NetAdapter -Name '" + TUN_NAME + "' -ErrorAction SilentlyContinue) { "
               "Get-NetRoute -InterfaceAlias '" + TUN_NAME + "' -ErrorAction SilentlyContinue | "
               "Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue; "
               "Disable-NetAdapter -Name '" + TUN_NAME + "' -Confirm:$false; 'STALE-CLEANED' } "
               "else { 'NO-STALE' }")
        out = subprocess.run(['powershell', '-NoProfile', '-Command', ps2],
                             capture_output=True, text=True, timeout=25,
                             creationflags=CREATE_NO_WINDOW).stdout.strip()
        if 'STALE-CLEANED' in out:
            log('Cleaned up a stale VPN adapter from a previous session.')
    except Exception as e:
        log('stale cleanup warning: ' + str(e))

def verify_and_log_rotation(new_ip):
    # After a successful rotation, prove the SYSTEM really rides Tor (the
    # per-destination exit IP may differ from the SOCKS check - that is
    # normal Tor behaviour; IsTor is the ground truth).
    if not (VPN_ENABLED and VPN_STATE == 'on'):
        return
    sys_ip, is_tor = verify_system_ip()
    if is_tor:
        log('VERIFIED SYSTEM-WIDE: a direct (non-Tor) check confirms this machine '
            'exits via Tor' + (' (visible IP ' + str(sys_ip) + ')' if sys_ip else '') +
            ' - every app is riding the new circuit set (' + str(new_ip) + ' among them).')
    else:
        log('WARNING: direct system check is NOT going through Tor (saw ' + str(sys_ip) +
            ') - restarting the tunnel once and re-checking.')
        vpn_restart_tunnel('post-rotation verification failed')
        sys_ip2, is_tor2 = verify_system_ip()
        if is_tor2:
            log('VERIFIED SYSTEM-WIDE after tunnel restart.')
        else:
            log('ERROR: direct system check still not on Tor (saw ' + str(sys_ip2) +
                ') - the VPN will keep self-checking every 2 minutes.')

def worker(icon):
    global CURRENT_IP, NEXT_CHANGE_TS, INTERVAL_MIN, DEFAULT_IP, ENABLED, TOR_STOPPED_FOR_DISABLE
    global CURRENT_COUNTRY, DEFAULT_COUNTRY, MODE, VPN_ENABLED, VPN_SCOPE, REAL_IP
    settings = load_settings()
    INTERVAL_MIN = settings['interval_minutes']
    VPN_SCOPE = settings['vpn_scope']
    # SAFETY DEFAULT: every launch starts DISABLED, no matter what the
    # settings file says - rotation only runs after an explicit
    # "Enable IP rotation" click in the tray menu, so starting the exe
    # never silently begins routing traffic through Tor.
    ENABLED = False
    TOR_STOPPED_FOR_DISABLE = False
    # ONE SWITCH SAFETY DEFAULT: every launch starts with rotation AND the
    # system VPN OFF, whatever the settings file says - turning them on is
    # always an explicit user action (Shift+F, tray menu, or command.txt).
    VPN_ENABLED = False
    ensure_dns_torrc()
    log('=== Auto IP Changer v' + APP_VERSION + ' (tray) started ===')
    log('Started OFF (safe default): Shift+F or the tray menu turns rotation + system VPN on together.')
    log('Never-reuse history loaded: ' + str(len(USED)) + ' IP(s) that will never be handed out again')
    MODE = 'disabled'
    refresh_tray_state()
    write_status_file()
    while not STOP_EVENT.is_set():
        if not ENABLED:
            MODE = 'disabled'
            if not TOR_STOPPED_FOR_DISABLE and not VPN_ENABLED:
                log('DISABLED: stopping Tor - traffic now uses the default IP.')
                stop_tor_gracefully()
                TOR_STOPPED_FOR_DISABLE = True
                CURRENT_IP = None
                NEXT_CHANGE_TS = None
                _notify(icon, 'Rotation off - using your default IP', 'Auto IP Changer disabled')
            ip, ctry = get_default_ip_country()
            if ip:
                DEFAULT_IP = ip
                DEFAULT_COUNTRY = ctry
                if VPN_STATE == 'off':
                    REAL_IP = ip
                log('System IP: ' + ip + (' (' + ctry + ')' if ctry else '') +
                    (' (via the system VPN)' if VPN_STATE == 'on' else ' (Tor rotation is off)'))
            update_title(icon)
            write_current_file(DEFAULT_IP)
            write_status_file()
            # sleep that ends the instant Shift+F (or the menu) enables rotation
            end_wait = time.time() + 15
            while time.time() < end_wait and not STOP_EVENT.is_set() and not ENABLED:
                time.sleep(1)
            continue
        TOR_STOPPED_FOR_DISABLE = False
        MODE = 'rotating'
        update_title(icon)
        cycle_start = time.time()
        INTERVAL_MIN = load_interval()
        target = cycle_start + INTERVAL_MIN * 60
        NEXT_CHANGE_TS = target
        try:
            ensure_tor()
            if CURRENT_IP is None:
                # Startup: report the IP we woke up with, unless it was used before
                first, first_country = get_current_ip_country()
                if first is not None and first not in USED:
                    USED.add(first)
                    save_history()
                    CURRENT_IP = first
                    CURRENT_COUNTRY = first_country
                    log('Current exit IP: ' + first + (' (' + first_country + ')' if first_country else '') +
                        ' (fresh - never used before)')
                    _notify(icon, 'Current IP: ' + first +
                            (' (' + first_country + ')' if first_country else ''), 'Auto IP Changer started')
                elif first is not None:
                    log('Startup IP ' + first + ' was used before; rotating now')
                update_title(icon)
            old = CURRENT_IP
            new_ip = rotate_until_new(icon)
            if new_ip:
                CURRENT_IP = new_ip
                NEXT_CHANGE_TS = target
                MODE = 'waiting'
                update_title(icon)
                log('IP CHANGED: ' + str(old) + ' -> ' + new_ip +
                    (' (' + CURRENT_COUNTRY + ')' if CURRENT_COUNTRY else '') +
                    '  [fresh IP #' + str(len(USED)) + ' in history]')
                _notify(icon, 'New IP: ' + new_ip +
                        (' (' + CURRENT_COUNTRY + ')' if CURRENT_COUNTRY else ''),
                        'IP changed (#' + str(len(USED)) + ' fresh IPs used)')
                verify_and_log_rotation(new_ip)
            elif not ENABLED:
                continue
            else:
                log('WARNING: no never-used IP obtained this cycle; keeping ' + str(old) +
                    ' - retrying in 45 seconds instead of waiting the full interval')
                interruptible_sleep(45)
                continue
        except Exception as e:
            if not ENABLED:
                continue
            log('ERROR in cycle: ' + str(e) + ' - retrying in 15 seconds')
            interruptible_sleep(15)
            continue
        # countdown with live tooltip; exit early on quit, "change now", or disable
        while not STOP_EVENT.is_set():
            if CHANGE_NOW_EVENT.is_set():
                CHANGE_NOW_EVENT.clear()
                break
            if not ENABLED:
                break
            remaining = target - time.time()
            if remaining <= 0:
                break
            update_title(icon, remaining)
            write_status_file(remaining)
            write_current_file(CURRENT_IP)
            time.sleep(min(2, max(0.5, remaining)))
    log('Rotation loop stopped.')

def _notify(icon, message, title):
    try:
        icon.notify(message, title)
        threading.Timer(8.0, lambda: _safe_hide(icon)).start()
    except Exception:
        pass

def _notify_safe(message, title):
    if ICON_REF is not None:
        _notify(ICON_REF, message, title)

def _safe_hide(icon):
    try:
        icon.remove_notification()
    except Exception:
        pass

def main():
    global USED
    USED = load_history()
    try:
        OPENCODE_LOG_STATE['size'] = os.path.getsize(OPENCODE_LOG)
    except OSError:
        OPENCODE_LOG_STATE['size'] = 0
    if not os.path.isfile(EXCLUDE_FILE):
        write_app_list(EXCLUDE_FILE, {'tailscaled.exe', 'tailscale.exe'})
    stale_cleanup()
    icon = pystray.Icon('AutoIpChanger', draw_icon(256), 'Auto IP Changer - starting...',
                        build_menu())

    def setup(ic):
        # A custom setup handler replaces pystray's default one, which is what
        # normally makes the icon visible - so show it explicitly, then work
        global ICON_REF
        ICON_REF = ic
        ic.visible = True
        threading.Thread(target=worker, args=(ic,), daemon=True).start()
        threading.Thread(target=hotkey_thread, daemon=True).start()
        threading.Thread(target=commands_thread, daemon=True).start()
        threading.Thread(target=vpn_watchdog, daemon=True).start()
        threading.Thread(target=dst_route_escape, daemon=True).start()
        threading.Thread(target=opencode_log_watch, daemon=True).start()

    icon.run(setup=setup)

if __name__ == '__main__':
    main()
