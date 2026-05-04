import socket


def create_raw_socket(interface):
    """
    Creates a raw socket that captures ALL packets.
    For loopback (lo) interface we use AF_INET instead of AF_PACKET.
    """
    if interface == "lo":
        sock = socket.socket(
            socket.AF_PACKET,
            socket.SOCK_RAW,
            socket.htons(0x0800)  # Only IPv4
        )
    else:
        sock = socket.socket(
            socket.AF_PACKET,
            socket.SOCK_RAW,
            socket.htons(3)
        )
    sock.bind((interface, 0))
    print(f"[*] Listening on interface: {interface}")
    return sock


def capture_packet(sock):
    """
    Waits for one packet and returns it.
    """
    raw_data, addr = sock.recvfrom(65535)
    return raw_data
