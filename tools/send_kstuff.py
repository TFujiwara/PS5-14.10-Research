#!/usr/bin/env python3
"""Send kstuff.elf to the PS5 elfldr payload loader.

Usage: python send_kstuff.py [--ip CONSOLE_IP] [--port PORT] [--elf PATH]
Defaults: ip=auto-detect from ARP sweep, port=9021, elf=kstuff_1423.elf
"""
import socket, sys, os, subprocess, argparse

ELF_PATH = r'E:\Proyectos\WIP\PS5-1410\kstuff-ng\kstuff_1423.elf'
SUBNET = '192.168.0.'

def ping(ip):
    r = os.system(f'ping -n 1 -w 1500 {ip} > nul 2>&1')
    return r == 0

def probe_port(ip, port, timeout=3):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        s.close()
        return True
    except (ConnectionRefusedError, socket.timeout, OSError):
        return False

def find_console():
    print('[*] Scanning for PS5...')
    for i in range(2, 255):
        ip = SUBNET + str(i)
        if ping(ip):
            print(f'  {ip}: alive')
    # Common payload ports
    print('[*] Probing payload ports on live hosts...')
    for i in range(2, 255):
        ip = SUBNET + str(i)
        if probe_port(ip, 9021, timeout=1):
            print(f'  {ip}:9021 OPEN (elfldr found!)')
            return ip
    return None

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--ip', default=None, help='PS5 IP (default: auto-detect)')
    parser.add_argument('--port', type=int, default=9021)
    parser.add_argument('--elf', default=ELF_PATH)
    args = parser.parse_args()

    elf_path = args.elf
    if not os.path.isfile(elf_path):
        print(f'ERROR: {elf_path} not found')
        sys.exit(1)
    elf_data = open(elf_path, 'rb').read()
    print(f'[*] ELF: {elf_path} ({len(elf_data)} bytes)')

    ip = args.ip
    if not ip:
        ip = find_console()
        if not ip:
            print('[!] No elfldr found on subnet. Specify --ip manually.')
            sys.exit(1)
    print(f'[*] Target: {ip}:{args.port}')

    # Verify ELF magic
    if elf_data[:4] != b'\x7fELF':
        print('[!] WARNING: file does not have ELF magic')

    print(f'[*] Sending {len(elf_data)} bytes to {ip}:{args.port}...')
    s = socket.socket()
    s.settimeout(15)
    try:
        s.connect((ip, args.port))
        print('[+] Connected!')
        s.sendall(elf_data)
        print(f'[+] Sent {len(elf_data)} bytes')
        # Try to read any response
        s.settimeout(5)
        try:
            resp = s.recv(4096)
            if resp:
                print(f'[<] Response: {resp[:200]}')
        except socket.timeout:
            print('[*] No response (payload may be loading...)')
        s.close()
        print('[+] DONE — kstuff.elf delivered')
    except ConnectionRefusedError:
        print('[!] Connection refused — elfldr not listening')
        print('    The JB may be gone. Re-run elnino first.')
        sys.exit(1)
    except socket.timeout:
        print('[!] Timeout — console network stack may be hung')
        sys.exit(1)
    except OSError as e:
        print(f'[!] Error: {e}')
        sys.exit(1)

if __name__ == '__main__':
    main()
