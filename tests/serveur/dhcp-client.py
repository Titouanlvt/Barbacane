#!/usr/bin/env python3
"""Client DHCP d'essai (trames brutes) pour tests/serveur/dhcp.sh ; jamais livré.
  dhcp-client.py INTERFACE MAC [--chaddr MAC] [--identifiant DUID] [--demander]   une demande ; écrit l'adresse reçue ou « rien »
  dhcp-client.py INTERFACE --flot N                          N demandes, chacune d'une MAC au hasard
  dhcp-client.py INTERFACE --serveur ADRESSE OFFERTE         faux serveur DHCP (répond à toute demande)
"""
import os, socket, struct, sys, time

MAGIE = b"\x63\x82\x53\x63"
octets = lambda m: bytes.fromhex(m.replace(":", ""))


def somme(b):
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def trame(src_mac, dst_mac, src, dst, sport, dport, charge):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(charge), 0) + charge
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", somme(ip)) + ip[12:]
    return dst_mac + src_mac + b"\x08\x00" + ip + udp


def bootp(op, xid, chaddr, options, yiaddr="0.0.0.0"):
    return struct.pack("!BBBBIHH4s4s4s4s16s64s128s", op, 1, 6, 0, xid, 0, 0x8000, b"\0" * 4, socket.inet_aton(yiaddr), b"\0" * 4, b"\0" * 4,
                       chaddr, b"", b"") + MAGIE + options + b"\xff" + b"\0" * 60


def lire(t):
    """(sport, dport, op, xid, chaddr, yiaddr, options) d'une trame DHCP, sinon None."""
    if t[12:14] != b"\x08\x00" or t[23] != 17:
        return None
    d = 14 + (t[14] & 15) * 4
    sport, dport = struct.unpack("!HH", t[d:d + 4])
    b = t[d + 8:]
    if len(b) < 240 or b[236:240] != MAGIE:
        return None
    o, i = {}, 240
    while i < len(b) and b[i] != 255:
        if b[i] == 0:
            i += 1
            continue
        o[b[i]] = b[i + 2:i + 2 + b[i + 1]]
        i += 2 + b[i + 1]
    return sport, dport, b[0], struct.unpack("!I", b[4:8])[0], b[28:34], socket.inet_ntoa(b[16:20]), o


def ouvrir(interface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    s.bind((interface, 0))
    return s


def attendre(s, xid, type_, delai=2.0):
    fin = time.time() + delai
    while (reste := fin - time.time()) > 0:
        s.settimeout(reste)
        try:
            r = lire(s.recv(2048))
        except socket.timeout:
            return None
        if r and r[2] == 2 and r[3] == xid and r[6].get(53) == bytes([type_]):
            return r
    return None


def main(a):
    s, tous = ouvrir(a[0]), b"\xff" * 6
    if a[1] == "--flot":
        for _ in range(int(a[2])):
            m = b"\x02" + os.urandom(5)
            s.send(trame(m, tous, "0.0.0.0", "255.255.255.255", 68, 67, bootp(1, 1, m, b"\x35\x01\x01")))
        return
    if a[1] == "--serveur":
        moi = b"\x02\xfa\x00\x00\x00\x01"
        while True:
            r = lire(s.recv(2048))
            if r and r[1] == 67 and r[2] == 1:
                s.send(trame(moi, tous, a[2], "255.255.255.255", 67, 68,
                             bootp(2, r[3], r[4], b"\x35\x01\x02\x36\x04" + socket.inet_aton(a[2]) + b"\x33\x04\x00\x00\x0e\x10", a[3])))
    mac = octets(a[1])
    ch = octets(a[a.index("--chaddr") + 1]) if "--chaddr" in a else mac
    ident = bytes.fromhex(a[a.index("--identifiant") + 1]) if "--identifiant" in a else b"\x01" + ch
    commun = b"\x3d" + bytes([len(ident)]) + ident
    xid = int.from_bytes(os.urandom(4), "big")
    s.send(trame(mac, tous, "0.0.0.0", "255.255.255.255", 68, 67, bootp(1, xid, ch, b"\x35\x01\x01" + commun)))
    r = attendre(s, xid, 2)
    if r and "--demander" in a:
        s.send(trame(mac, tous, "0.0.0.0", "255.255.255.255", 68, 67,
                     bootp(1, xid, ch, b"\x35\x01\x03" + commun + b"\x32\x04" + socket.inet_aton(r[5]) + b"\x36\x04" + r[6][54])))
        r = attendre(s, xid, 5)
    print(f"{r[5]} options={','.join(str(k) for k in sorted(r[6]))}" if r else "rien")


main(sys.argv[1:])
