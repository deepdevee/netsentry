import struct
import socket


def parse_ethernet(data):
    """
    Ethernet header = first 14 bytes of every packet.
    Protocol 2048 = IPv4.
    """
    # Check loopback (4 byte header)
    if len(data) > 4:
        try:
            proto_check = struct.unpack('!H', data[2:4])[0]
            if proto_check == 2048:
                return 2048, data[4:]
        except:
            pass

    # Standard ethernet header (14 bytes)
    try:
        dest_mac, src_mac, proto = struct.unpack('!6s6sH', data[:14])
        return proto, data[14:]
    except:
        return 0, data


def parse_ip(data):
    """
    IP header = 20 bytes.
    Protocol 6 = TCP.
    """
    if len(data) < 20:
        return None, None, None, b''

    try:
        header   = struct.unpack('!BBHHHBBH4s4s', data[:20])
        ihl      = (header[0] & 0xF) * 4
        protocol = header[6]
        src_ip   = socket.inet_ntoa(header[8])
        dest_ip  = socket.inet_ntoa(header[9])
        return src_ip, dest_ip, protocol, data[ihl:]
    except:
        return None, None, None, b''


def parse_tcp(data):
    """
    TCP header = 20 bytes.
    Returns src_port, dest_port, payload only.
    """
    if len(data) < 20:
        return None, None, b''

    try:
        header      = struct.unpack('!HHLLBBHHH', data[:20])
        src_port    = header[0]
        dest_port   = header[1]
        data_offset = (header[4] >> 4) * 4
        payload     = data[data_offset:]
        return src_port, dest_port, payload
    except:
        return None, None, b''
