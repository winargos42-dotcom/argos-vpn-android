#!/usr/bin/env python3
"""Loopback-only HTTPS fixture for the disposable Android VMess test."""
import argparse, http.server, json, os, pathlib, re, secrets, socket, ssl, struct, subprocess, threading, time, uuid

LOCAL='127.0.0.1'
HOST='edge.argos.test'
TARGET='192.0.2.1'
PORTS={'tcp':10443,'h2':11443,'h3':12443}

def stream(transport,tls):
    settings={'network':'tcp','security':'tls','tlsSettings':tls}
    if transport!='tcp':
        settings['network']='xhttp'
        if 'serverName' in tls:tls['minVersion']='1.3'
        else:settings['xhttpSettings']={'path':'/','mode':'auto'}
        tls['alpn']=[transport]
    return settings

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*_): pass
    def do_GET(self):
        if self.path=='/health' and self.headers.get('Host')==HOST:
            result=b'OK'
            name='healthy'
        elif re.fullmatch('/probe/[a-f0-9]{32}',self.path) and self.headers.get('Host')==TARGET:
            result=('ARGOS/'+self.path.rsplit('/',1)[1]).encode()
            name='probe'
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header('Content-Length',str(len(result)))
        self.send_header('Connection','close')
        self.end_headers()
        self.wfile.write(result)
        (self.server.root/name).write_text('PASS\n')

class Web(http.server.ThreadingHTTPServer):
    def get_request(self):
        s,addr=super().get_request()
        s.settimeout(5)
        return self.ctx.wrap_socket(s,server_side=True),addr

def create(root):
    os.umask(0o077)
    def openssl(*a):
        subprocess.run(['openssl',*a],cwd=root,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout','root.key','-days','1','-subj','/CN=ARGOS local CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-out','ca.pem')
    openssl('req','-new','-newkey','rsa:2048','-nodes','-keyout','server.key','-subj','/CN='+HOST,'-out','peer.csr')
    (root/'ext').write_text('basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:'+HOST+',IP:'+LOCAL+',IP:'+TARGET+'\n')
    openssl('x509','-req','-in','peer.csr','-CA','ca.pem','-CAkey','root.key','-set_serial','2','-days','1','-sha256','-extfile','ext','-out','server.pem')
    (root/'root.key').unlink()
    web=Web((LOCAL,0),Handler)
    web.ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    web.ctx.load_cert_chain(root/'server.pem',root/'server.key')
    web.root=root
    port=web.server_port
    lines=lambda name:(root/name).read_text().splitlines()
    cert={'certificate':lines('server.pem'),'key':lines('server.key')}
    # A separate ID for each listener prevents cross-transport fallback.
    inbounds=[]
    for transport,listen_port in PORTS.items():
        ident=str(uuid.uuid4())
        (root/('id-'+transport)).write_text(ident)
        inbounds.append({'protocol':'vmess','listen':LOCAL,'port':listen_port,
                         'settings':{'clients':[{'id':ident}]},
                         'streamSettings':stream(transport,{'certificates':[cert]})})
    # No direct outbound. Forward only the two synthetic targets to our local HTTPS listener.
    out={'tag':'local','protocol':'freedom','settings':{'redirect':f'{LOCAL}:{port}','firewall':[{'action':'allow','network':'tcp','ip':[LOCAL],'port':port},{'action':'block'}]}}
    rules=[{'type':'field','network':'tcp','port':'443','outboundTag':'local',**d} for d in ({'domain':['full:'+HOST]},{'ip':[TARGET+'/32']})]
    server={'log':{'loglevel':'none'},'inbounds':inbounds,'outbounds':[{'protocol':'blackhole','tag':'drop'},out],'routing':{'domainStrategy':'AsIs','rules':rules}}
    (root/'peer.json').write_text(json.dumps(server))
    (root/'port').write_text(str(port))
    return web

def verify(xray,root,web):
    threading.Thread(target=web.serve_forever,daemon=True).start()
    def free():
        with socket.socket() as l:
            l.bind((LOCAL,0))
            return l.getsockname()[1]
    priv=free()
    trust={'certificate':(root/'ca.pem').read_text().splitlines(),'usage':'verify'}
    def read(s,n):
        b=s.read(n)
        assert len(b)==n
        return b
    def get(name,path,expected):
        with socket.create_connection((LOCAL,priv),timeout=6) as raw:
            raw.sendall(bytes([5,1,0]))
            with raw.makefile('rb') as f:
                assert read(f,2)==bytes([5,0])
                dst=bytes([1])+socket.inet_aton(name) if name==TARGET else bytes([3,len(name)])+name.encode()
                raw.sendall(bytes([5,1,0])+dst+struct.pack('!H',443))
                assert read(f,4)==bytes([5,0,0,1])
                read(f,6)
            ctx=ssl.create_default_context(cafile=str(root/'ca.pem'))
            with ctx.wrap_socket(raw,server_hostname=name) as s:
                s.sendall(f'GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n'.encode())
                data=s.makefile('rb').read()
                assert data.startswith(b'HTTP/1.0 200 ') and data.split(b'\r\n\r\n',1)[1]==expected
    def launch(cfg):
        return subprocess.Popen([xray,'run','-c',str(root/(cfg+'.json'))],stdout=subprocess.DEVNULL)
    peer=launch('peer')
    try:
        time.sleep(.25)
        assert peer.poll() is None
        for transport,listen_port in PORTS.items():
            outbound={'protocol':'vmess','settings':{'address':LOCAL,'port':listen_port,
                      'id':(root/('id-'+transport)).read_text(),'security':'aes-128-gcm'},
                      'streamSettings':stream(transport,{'serverName':LOCAL,'disableSystemRoot':True,'certificates':[trust]})}
            client={'inbounds':[{'listen':LOCAL,'port':priv,'protocol':'socks','settings':{'auth':'noauth','udp':False}}],'outbounds':[outbound]}
            (root/'client.json').write_text(json.dumps(client))
            for flag in ('healthy','probe'):(root/flag).unlink(missing_ok=True)
            p=launch('client')
            try:
                time.sleep(.25)
                assert p.poll() is None
                get(HOST,'/health',b'OK')
                token=secrets.token_hex(16)
                get(TARGET,'/probe/'+token,('ARGOS/'+token).encode())
                for flag in ('healthy','probe'):assert (root/flag).read_text()=='PASS\n'
                label='TCP' if transport=='tcp' else 'XHTTP '+transport
                print(f'PASS Linux Xray VMess {label} TLS and HTTPS to loopback for health + random nonce')
            finally:
                p.terminate()
                p.wait(3)
    finally:
        peer.terminate()
        peer.wait(3)
        web.shutdown()

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('directory',type=pathlib.Path)
    parser.add_argument('--verify-linux',type=pathlib.Path)
    p=parser.parse_args()
    with create(p.directory) as web:
        if p.verify_linux:verify(p.verify_linux,p.directory,web)
        else:web.serve_forever()
