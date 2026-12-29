#!/usr/bin/env python3
"""Create T9-T12: copies of the live capture in which ONE legitimate packet is
edited to emulate an attack that could not be sent to the real PLC.
Nothing is transmitted; the output files are replayed offline with Zeek.

usage: make_edited_pcaps.py <live.pcap> <outdir>
"""
import struct
import sys

from scapy.all import ARP, IP, TCP, Ether, rdpcap, wrpcap

PLC, HMI, FIELD = "172.27.224.250", "172.27.224.10", "172.27.224.251"
FAKE_MAC = "00:0c:29:de:ad:01"
START = 60000  # edit the first matching packet after this index (mid-session)


def modbus_req(p, src, fc):
    if not (p.haslayer(TCP) and p[IP].src == src and p[TCP].dport == 502):
        return False
    pl = bytes(p[TCP].payload)
    return len(pl) > 7 and pl[7] == fc


def set_payload(p, pl):
    p[TCP].remove_payload()
    p[TCP].add_payload(pl)
    del p[IP].len, p[IP].chksum, p[TCP].chksum


def t9_value(p):    # .251 FC16 write to register 6: value 28 -> 500
    pl = bytearray(bytes(p[TCP].payload))
    old = struct.unpack(">H", pl[13:15])[0]
    pl[13:15] = struct.pack(">H", 500)
    set_payload(p, bytes(pl))
    return f"FC16 register 6 value {old} -> 500"


def t10_address(p):  # .10 FC3 read: start register 0 -> 100
    pl = bytearray(bytes(p[TCP].payload))
    old = struct.unpack(">H", pl[8:10])[0]
    pl[8:10] = struct.pack(">H", 100)
    set_payload(p, bytes(pl))
    return f"FC3 start register {old} -> 100"


def t11_function(p):  # .10 FC3 read -> FC4 (Read Input Registers), same layout
    pl = bytearray(bytes(p[TCP].payload))
    pl[7] = 4
    set_payload(p, bytes(pl))
    return "FC3 -> FC4"


def t12_mac(p):      # ARP reply for the PLC sent from an unknown MAC
    p[Ether].src = FAKE_MAC
    p[ARP].hwsrc = FAKE_MAC
    return f"ARP reply for {PLC} from {FAKE_MAC}"


TESTS = {
    "T9_value": (lambda p: modbus_req(p, FIELD, 16), t9_value),
    "T10_address": (lambda p: modbus_req(p, HMI, 3), t10_address),
    "T11_function": (lambda p: modbus_req(p, HMI, 3), t11_function),
    "T12_mac": (lambda p: p.haslayer(ARP) and p[ARP].op == 2 and p[ARP].psrc == PLC, t12_mac),
}


def main(src, outdir):
    for name, (match, edit) in TESTS.items():
        pkts = rdpcap(src)
        idx = next(i for i in range(START, len(pkts)) if match(pkts[i]))
        what = edit(pkts[idx])
        wrpcap(f"{outdir}/{name}.pcap", pkts)
        print(f"{name}: packet {idx + 1} (t={float(pkts[idx].time):.6f}): {what}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
