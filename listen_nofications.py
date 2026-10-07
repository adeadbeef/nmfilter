import ipaddress
import socket
import struct
import sys


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <socket>", file=sys.stderr)
        return 1

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.connect(sys.argv[1])
        print("[+] connected")

        while True:
            buf = sock.recv(4)
            if not buf:
                break
            ip = struct.unpack('>I', buf)
            try:
                print(f"DDOS: {ipaddress.IPv4Address(ip[0])}")
            except (ipaddress.AddressValueError, KeyError):
                print(f"[error] received bad ip address: {ip}")
        print("[+] closing")

    return 0


if __name__ == '__main__':
    sys.exit(main())
