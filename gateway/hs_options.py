#!/usr/bin/env python3
"""Headscale settings, users and devices. Never print private keys or the full configuration."""
from __future__ import annotations
import errno
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess as sp
import sys
import time
import urllib.request

D = Path('/data/ucg-fiber')
C = D/'current'
UNIT = 'ucgf-headscale.service'
RUN = Path('/run/ucg-fiber')
DERP = 'https://controlplane.tailscale.com/derpmap/default'
PRIVATE = tuple(map(ip.ip_network, ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')))
DEFAULTS = {'0.0.0.0/0','::/0'}
LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
FQDN = rf'(?=.{{4,253}}$)(?:{LABEL}\.)+(?=[a-z0-9-]*[a-z]){LABEL}'
USER = r'[a-z][a-z0-9._-]{1,62}'
AUTH = r'hskey-authreq-[A-Za-z0-9_-]{10,80}'
FIELDS = {'url','mode','address','port','domain','email','proxy'}

def require(yes, reason):
    if not yes: raise ValueError(reason)

def validate(raw):
    """Accept only the settings offered by the wizard. Return one canonical form."""
    require(isinstance(raw,dict) and raw.keys()==FIELDS,'Incomplete Headscale settings.')
    require(all(isinstance(raw[k],str) for k in FIELDS-{'port'}) and type(raw['port']) is int,
            'Invalid Headscale settings.')
    match=re.fullmatch(rf'https://({FQDN})(?::([1-9][0-9]{{0,4}}))?/?',raw['url'].lower())
    require(match,'Use a public HTTPS address with a domain name, such as https://vpn.example.com.')
    host,outside=match[1],int(match[2] or 443)
    require(outside<=65535,'Invalid port in the public address.')
    require(raw['mode'] in ('acme','proxy'),'Choose automatic certificates or a reverse proxy.')
    try:address=ip.IPv4Address(raw['address'])
    except ValueError:raise ValueError('Choose a gateway LAN address.') from None
    require(any(address in n for n in PRIVATE),'Choose a gateway LAN address.')
    require(1024<=raw['port']<=65535,'The local port must be between 1024 and 65535.')
    domain=raw['domain'].lower()
    require(re.fullmatch(FQDN,domain),'Use a full domain for device names, such as tailnet.internal.')
    # Clients resolve names below this domain through the VPN. The server must stay outside.
    require(host!=domain and not host.endswith('.'+domain),
            'The device domain cannot contain the public server address.')
    email,proxy=raw['email'],raw['proxy']
    if raw['mode']=='acme':
        require(outside==443,"Let's Encrypt validation needs the standard HTTPS port in the public address.")
        require(not email or re.fullmatch(r'[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{3,190}',email),'Invalid email address.')
        require(not proxy,'A proxy address only applies to reverse proxy mode.')
    else:
        require(not email,'An email address only applies to automatic certificates.')
        try:peer=ip.IPv4Address(proxy)
        except ValueError:raise ValueError('Enter the private IPv4 address of the reverse proxy.') from None
        require(any(peer in n for n in PRIVATE),'Enter the private IPv4 address of the reverse proxy.')
        proxy=str(peer)
    return dict(url='https://'+host+('' if outside==443 else ':'+str(outside)),mode=raw['mode'],
                address=str(address),port=raw['port'],domain=domain,email=email,proxy=proxy)

def read_settings(state):
    path=state/'settings.json'
    require(not path.is_symlink(),'Invalid Headscale settings file.')
    if not path.exists():return None
    require(path.is_file() and path.stat().st_size<8192,'Invalid Headscale settings file.')
    return validate(json.loads(path.read_text()))

def write_settings(state, settings):
    path=state/'settings.json'
    require(not path.is_symlink(),'Invalid Headscale settings file.')
    if settings is None:
        path.unlink(missing_ok=True)
        return
    tmp=state/'.settings.tmp'
    with tmp.open('w') as out:
        json.dump(settings,out,sort_keys=True)
        out.flush()
        os.fsync(out.fileno())
    tmp.chmod(0o600)
    tmp.replace(path)

def render(settings, state, run, online):
    """Without settings the server only answers on a random loopback port."""
    config={
        'server_url':settings['url'] if settings else 'http://127.0.0.1:8080',
        'listen_addr':f"{settings['address']}:{settings['port']}" if settings else '127.0.0.1:0',
        # The local CLI uses the private socket. Do not expose metrics or remote administration.
        'metrics_listen_addr':'','grpc_listen_addr':'127.0.0.1:0','grpc_allow_insecure':False,
        'trusted_proxies':[settings['proxy']+'/32'] if settings and settings['proxy'] else [],
        'noise':{'private_key_path':str(state/'noise_private.key')},
        'prefixes':{'v4':'100.64.0.0/10','v6':'fd7a:115c:a1e0::/48','allocation':'sequential'},
        # An unreachable map stops the server at startup, so only request it when it answers.
        'derp':{'server':{'enabled':False},'urls':[DERP] if online else [],
                'paths':[] if online else [str(Path(__file__).resolve().with_name('derp.map'))],
                'auto_update_enabled':online,'update_frequency':'3h'},
        'disable_check_updates':True,
        'database':{'type':'sqlite','sqlite':{'path':str(state/'db.sqlite'),'write_ahead_log':True}},
        'dns':{'magic_dns':True,'base_domain':settings['domain'] if settings else 'tailnet.internal',
               'override_local_dns':False,'nameservers':{'global':[]}},
        'unix_socket':str(run/'hs.sock'),'unix_socket_permission':'0700',
        'policy':{'mode':'file','path':str(state/'policy.hujson') if (state/'policy.hujson').is_file() else ''},
        'logtail':{'enabled':False},'log':{'level':'info','format':'text'},
    }
    if settings and settings['mode']=='acme':
        config.update({'acme_url':'https://acme-v02.api.letsencrypt.org/directory','acme_email':settings['email'],
                       'tls_letsencrypt_hostname':settings['url'].removeprefix('https://'),
                       'tls_letsencrypt_cache_dir':str(state/'acme'),
                       'tls_letsencrypt_challenge_type':'TLS-ALPN-01'})
    return config

def relay_map_available():
    try:
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(DERP,timeout=5) as reply:
            return bool(json.loads(reply.read(2*1024**2)).get('Regions'))
    except (OSError,ValueError,AttributeError):
        return False

def prepare(state, run):
    settings=read_settings(state)
    target=run/'headscale.json'
    tmp=run/'.headscale.tmp'
    tmp.write_text(json.dumps(render(settings,state,run,relay_map_available()),indent=1)+'\n')
    tmp.chmod(0o600)
    tmp.replace(target)

def hs(*args, timeout=15):
    """Run one local administrative request. Results and errors are both JSON."""
    result=sp.run([str(C/'headscale'),'--config',str(RUN/'headscale.json'),*args,'--output','json'],
                  text=True,capture_output=True,timeout=timeout)
    try:
        if not result.returncode:return json.loads(result.stdout)
        reason=json.loads(result.stderr)['error']
    except (ValueError,KeyError,TypeError):reason=''
    reason=re.sub(r'(?:[a-z ]+: )*rpc error: code = \w+ desc = ','',reason) if isinstance(reason,str) else ''
    for text,message in (('UNIQUE constraint','That user already exists.'),
                         ('not found in registration cache','This code expired. Sign in again on the device to get a new one.'),
                         ('invalid length','Copy the full code that starts with hskey-authreq-.')):
        if text in reason:raise ValueError(message)
    if not reason or 'connecting to' in reason or not reason.isprintable():
        raise ValueError('Headscale did not answer. Open Status and diagnostics.')
    raise ValueError('Headscale rejected the request · '+reason[:160])

def healthy():
    try:return hs('health',timeout=8).get('database_connectivity') is True
    except (ValueError,AttributeError,OSError,sp.SubprocessError):return False

def rows(*args):
    data=hs(*args)
    if data is None:return []
    require(isinstance(data,list) and all(isinstance(x,dict) for x in data),'Unrecognized Headscale response.')
    return data

def number(value):
    require(type(value) is int and value>0,'Unrecognized Headscale response.')
    return value

def text(value):
    value=value if isinstance(value,str) else ''
    return ''.join(c for c in value if c.isprintable())[:80]

def users():
    return [dict(id=number(u.get('id')),name=text(u.get('name'))) for u in rows('users','list')]

def strings(value):
    value=value or []
    require(isinstance(value,list) and all(isinstance(s,str) for s in value),'Unrecognized Headscale response.')
    return sorted({str(ip.ip_network(s)) for s in value})

def nodes():
    result=[]
    for n in rows('nodes','list'):
        owner=n.get('user') if isinstance(n.get('user'),dict) else {}
        result.append(dict(id=number(n.get('id')),name=text(n.get('given_name') or n.get('name')),
            user=text(owner.get('name')),online=n.get('online') is True,
            addresses=[str(ip.ip_address(a)) for a in n.get('ip_addresses') or []],
            offered=strings(n.get('available_routes')),approved=strings(n.get('approved_routes'))))
    return result

def info():
    settings=read_settings(D/'hs')
    up=healthy()
    return dict(state='Unavailable' if not up else 'Running' if settings else 'NotConfigured',
                settings=settings,users=users() if up else [],nodes=nodes() if up else [])

def reachable(settings):
    """A public check from the gateway. A failure can also mean missing NAT loopback."""
    try:
        context=ssl.create_default_context()
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
        # The first request can wait for the certificate.
        with opener.open(settings['url']+'/health',timeout=25) as reply:
            return json.loads(reply.read(4096)).get('status')=='pass'
    except (OSError,ValueError,AttributeError):
        return False

def check_listener(settings, old):
    records=sp.run([str(C/'manage'),'lan-records'],text=True,capture_output=True,timeout=12)
    require(records.returncode==0,'Could not read the gateway networks.')
    found=[line for line in records.stdout.splitlines() if line.split()[-1].partition('/')[0]==settings['address']]
    require(len(found)==1,'The selected address does not match exactly one LAN on this gateway.')
    if old and (old['address'],old['port'])==(settings['address'],settings['port']):return
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        try:probe.bind((settings['address'],settings['port']))
        except OSError as exc:
            raise ValueError(f"Port {settings['port']} is in use. Choose another." if exc.errno==errno.EADDRINUSE
                             else 'Cannot listen on the selected address.') from None

def restart(settings):
    sp.run(['systemctl','restart',UNIT],check=True,stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=60)
    for _ in range(20):
        if healthy():
            if settings is None:return
            try:
                with socket.create_connection((settings['address'],settings['port']),timeout=3):return
            except OSError:pass
        time.sleep(1)
    raise ValueError('Headscale did not start with these settings.')

def apply(settings):
    state=D/'hs'
    old=read_settings(state)
    if settings is not None:
        settings=validate(settings)
        check_listener(settings,old)
    if settings==old:
        print('These settings already match.')
        return
    write_settings(state,settings)
    try:restart(settings)
    except (ValueError,OSError,sp.SubprocessError) as err:
        write_settings(state,old)
        try:restart(old)
        except (ValueError,OSError,sp.SubprocessError):
            raise ValueError('Rollback unconfirmed. Check the Headscale service.') from err
        raise ValueError('Headscale did not start with these settings. Previous settings restored.') from err
    print('Headscale settings verified.' if settings else 'Public access is off. Users and devices were kept.')

def user_id(name):
    match=[u['id'] for u in users() if u['name']==name]
    require(len(match)==1,'That user does not exist.')
    return str(match[0])

def add_user(name):
    require(re.fullmatch(USER,name),'Use 2 to 63 lowercase letters, digits, dots, hyphens or underscores. Start with a letter.')
    hs('users','create',name)
    print('User '+name+' created.')

def add_key(name):
    """One device, one hour. The key is shown once and never stored by the manager."""
    settings=read_settings(D/'hs')
    require(settings,'Set the public address first.')
    key=hs('preauthkeys','create','--user',user_id(name),'--expiration','1h')
    value=key.get('key') if isinstance(key,dict) else None
    require(isinstance(value,str) and re.fullmatch(r'[A-Za-z0-9_-]{20,200}',value),'Unrecognized Headscale response.')
    print(json.dumps(dict(url=settings['url'],key=value)))

def register(name,auth):
    require(re.fullmatch(AUTH,auth),'Copy the full code that starts with hskey-authreq-.')
    user_id(name)
    hs('auth','register','--user',name,'--auth-id',auth)
    print('Device approved for '+name+'.')

def node(value):
    require(re.fullmatch('[1-9][0-9]{0,18}',value),'Unknown device.')
    match=[n for n in nodes() if n['id']==int(value)]
    require(len(match)==1,'That device no longer exists.')
    return match[0]

def approve(value,routes):
    item=node(value)
    wanted=strings([r for r in routes.split(',') if r])
    require(set(wanted)<=set(item['offered']),'The device does not offer every selected route.')
    require(not DEFAULTS&set(wanted) or DEFAULTS<=set(wanted),'Approve both exit node routes together.')
    hs('nodes','approve-routes','--identifier',value,'--routes',','.join(wanted))
    require(set(node(value)['approved'])==set(wanted),'Route approval unconfirmed. Check the device.')
    print('Routes updated for '+item['name']+'.')

def remove(value):
    item=node(value)
    hs('nodes','delete','--identifier',value,'--force')
    print('Device '+item['name']+' removed.')

def report():
    current=info()
    settings=current['settings']
    # Status output often ends up in public issues.
    print(json.dumps(dict(current,settings=settings and dict(settings,email=''))))

def wait_ready():
    read_settings(D/'hs')
    for _ in range(20):
        if healthy():
            print('Headscale · service answered')
            return
        time.sleep(1)
    raise ValueError('The service is not ready.')

COMMANDS={'hs-info':(0,lambda:print(json.dumps(info()))),
          'hs-check':(0,lambda:print(json.dumps(dict(reachable=bool(s:=read_settings(D/'hs')) and reachable(s))))),
          'hs-options':(1,lambda raw:apply(json.loads(raw))),'hs-off':(0,lambda:apply(None)),
          'hs-user':(1,add_user),'hs-key':(1,add_key),'hs-register':(2,register),
          'hs-routes':(2,approve),'hs-remove':(1,remove),'report':(0,report),'validate':(0,wait_ready)}

def main(args):
    if len(args)==3 and args[0]=='prepare':return prepare(Path(args[1]),Path(args[2]))
    count,action=COMMANDS.get(args[0] if args else '',(None,None))
    require(action and len(args)==count+1,'Unknown Headscale action.')
    action(*args[1:])

if __name__=='__main__':
    os.umask(0o077)
    try:main(sys.argv[1:])
    except (ValueError,OSError,sp.SubprocessError,KeyError,TypeError,AttributeError) as exc:
        sys.exit('Headscale · '+(str(exc) if isinstance(exc,ValueError) and not isinstance(exc,json.JSONDecodeError)
                                 else 'Could not complete the operation.'))
