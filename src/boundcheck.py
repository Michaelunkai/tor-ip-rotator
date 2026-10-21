import socket, struct, ssl, json, sys
def bound_get(host, path):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(25)
    s.setsockopt(socket.IPPROTO_IP, 31, struct.pack('I', socket.htonl(16)))
    s.connect((socket.gethostbyname(host), 443))
    tls = ssl.create_default_context().wrap_socket(s, server_hostname=host)
    tls.sendall(('GET ' + path + ' HTTP/1.0\r\nHost: ' + host + '\r\n\r\n').encode())
    data = b''
    while True:
        p = tls.recv(4096)
        if not p: break
        data += p
    return data.split(b'\r\n\r\n',1)[1].decode()
try:
    print('BOUNDCHECK:', bound_get('check.torproject.org', '/api/ip'))
except Exception as e:
    print('BOUNDCHECK-FAIL:', e)
