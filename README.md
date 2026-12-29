# Zeek Modbus allowlist monitor for an ICS testbed

A passive Zeek monitor for an OT testbed with a Schneider Electric Modicon M340 PLC. It compares every
Modbus/TCP request with the behaviour measured in a previous assessment (who may talk to the PLC, with which
function codes, registers and values), and also detects port scans, ARP sweeps, unknown hosts and MAC changes.
Zeek only listens: it sends nothing and blocks nothing.

This repository holds the scripts, test procedure and result logs of the evaluation described in the report
*Defence, Mitigation and Continuous Monitoring Strategy for an Industrial Control System Testbed*
(Infraestruturas Seguras, University of Coimbra, 2026/27).

## Contents

| Path | Content |
|---|---|
| `zeek/modbus_guard.zeek` | The detection script (allowlist, value ranges, scan/ARP/inventory checks) |
| `zeek/harden.zeek` | Keeps Zeek's Modbus parser attached after a malformed message (test T4) |
| `tools/make_edited_pcaps.py` | Creates the T9–T12 captures: copies of the live capture with one packet edited |
| `results/T*/` | Logs of every replayed test |
| `results/live/` | Logs of the live run on the testbed, the test log (`tests.log`) and the script version that ran live (`zeek_as_run/`) |
| `snort/` | Snort setup of the comparison: Dockerfile, `make_conf.sh` (applies the practical-class steps to the default `snort.conf`), the generated `snort.conf` and the rules |
| `results/snort/T*/alert` | Snort alerts for the same captures |
| `captures.sha256` | SHA-256 of the captures used (not included, see below) |
| `MANIFEST.sha256` | SHA-256 of every file in this repository |

Per test folder: `notice.log` (alerts for the operator, grouped per type, source and target for 10 min),
`modbus_guard.log` (one line per violation, no grouping), and Zeek's standard `modbus.log.gz` and `conn.log.gz`.

**The packet captures are not published**: they contain the traffic of other users of the shared testbed.
Their hashes are in `captures.sha256`.

The live run (T5–T8) used the script before `21` (Write File Record) was added to `write_fcs`; that version is in
`results/live/zeek_as_run/`. All replays in `results/T*/` were re-run with the current version. The change affects
only T3 (one request moves from Unauthorized_Client to Unauthorized_Write).

## Setup

Use the same Zeek image everywhere, so the results can be reproduced:

```bash
IMG=zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366   # Zeek 9.0.2
docker pull $IMG
```

## Level 1: replaying the captures (no traffic sent)

Run from a folder that contains `zeek/` and the captures. Each test writes its logs to `results/<test>/`.

```bash
replay () {   # replay <test> <pcap> <scripts...>
  mkdir -p results/$1
  docker run --rm --network none -v "$PWD/$2:/in.pcap:ro" -v "$PWD/zeek:/zeek:ro" \
    -v "$PWD/results/$1:/out" -w /out $IMG zeek -C -r /in.pcap "${@:3}"
}
replay T1 night.pcap        /zeek/modbus_guard.zeek /zeek/harden.zeek
replay T2 active_scan.pcap  /zeek/modbus_guard.zeek /zeek/harden.zeek
replay T3 arp_scan.pcap     /zeek/modbus_guard.zeek /zeek/harden.zeek
replay T4 arp_scan.pcap     /zeek/modbus_guard.zeek            # default Zeek, no harden.zeek
replay T5-8_replay live_20261224_1115.pcap /zeek/modbus_guard.zeek /zeek/harden.zeek
```

To count the results of a test:

```bash
docker run --rm -i $IMG zeek-cut note msg < results/T1/notice.log | sort | uniq -c
docker run --rm -i $IMG zeek-cut kind src fc < results/T3/modbus_guard.log | sort | uniq -c
```

## Level 2: live on the testbed

The sensor was a Kali VM whose interface `eth2` receives the mirror port of the testbed switch and has no IP
address. tcpdump recorded the same interface so the session could be replayed afterwards:

```bash
sudo tcpdump -i eth2 -n -s 0 -w live_$(date -u +%Y%m%d_%H%M).pcap
sudo docker run --rm --name zeek-live --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -v $PWD/zeek:/zeek:ro -v $PWD/results/live:/out -w /out $IMG \
  zeek -C -i eth2 /zeek/modbus_guard.zeek /zeek/harden.zeek
```

The tests were sent from the analyst VM (.49) on `eth1`, at least 5 minutes apart. All are read-only; no write was
sent to the PLC.

| Test | Command |
|---|---|
| T5 baseline | No action for 2 h 06 min |
| T6 unauthorised client | `printf '\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01' \| nc -w 2 172.27.224.250 502 \| xxd` |
| T7 engineering access | `sudo nmap -Pn -sT -p 502 -e eth1 --script modicon-info 172.27.224.250` (script from [DigitalBond Redpoint](https://github.com/digitalbond/Redpoint)) |
| T8 port scan | `sudo nmap -sT -T2 -Pn -e eth1 --excludefile exclude.txt -p 21,22,23,80,102,443,502,4840,20000,44818,47808 172.27.224.200` |

## Level 3: edited copies of the live capture (T9–T12, no traffic sent)

The detections that would need a write to the PLC or a spoofed device are tested on copies of the live capture
in which one legitimate packet is edited with Scapy:

```bash
python3 tools/make_edited_pcaps.py live_20261224_1115.pcap edited
for t in T9_value T10_address T11_function T12_mac; do
  replay $t edited/$t.pcap /zeek/modbus_guard.zeek /zeek/harden.zeek
done
```

## Results

| Test | Input | Result |
|---|---|---|
| T1 | `night.pcap`, 17 h (baseline the allowlist was derived from) | 0 of 257,285 requests from .10 and .251 flagged; 17 notices, all real scans by student VMs |
| T2 | Active-phase capture, 15 Nov | 19 of 19 UMAS/identification requests from .44 flagged |
| T3 | Host-discovery capture, 18 Nov | 259 of 259 requests of a function-code sweep flagged (248 client, 7 write, 4 engineering) + 5 malformed; 6 notices |
| T4 | Same, default Zeek | 9 of 259 flagged: parser removed after the first malformed request, UMAS missed |
| T5 | Live, 2 h 06 min | 0 notices |
| T6 | Live, one FC 3 read | Unauthorized_Client, raised on the request packet (same timestamp) |
| T7 | Live, `modicon-info` | 19 of 19 requests flagged as Engineering_Access |
| T8 | Live, 11-port scan | Port_Scan at the 8th port |
| T9 | Live copy, write value 28 → 500 | Unexpected_Value |
| T10 | Live copy, read register 0 → 100 | Unauthorized_Address |
| T11 | Live copy, FC 3 → FC 4 | Unauthorized_Function |
| T12 | Live copy, ARP reply for the PLC from a fake MAC | MAC_Change |

Independent false-alarm check (traffic recorded outside the baseline period: later on 15 Nov, on 18 Nov and on 24 Dec): 56,672 legitimate requests over 3.7 h
in T2 (14,559), T3 (5,963) and the live session (36,150), none flagged. During the live run Zeek received
117,274 packets and dropped none.

## Comparison with Snort and the Quickdraw signatures

The same captures were replayed through Snort with the configuration of practical class 7 (passive IDS, default rule sets
disabled, arpspoof preprocessor for .10 and .250, Snort's preprocessor rules, DigitalBond Quickdraw `modbus.rules` and
`modicon.rules` with MODBUS_CLIENT .10/.251, MODICON_CLIENT .10). Snort 2.9.15.1 (Ubuntu 22.04 package; the class built
2.9.20). The package default also enables Snort's Modbus preprocessor (gid 144); `sfportscan` stays disabled, as in class.

```bash
docker build -t a2-snort:local snort/
docker run --rm -v $PWD/snort/make_conf.sh:/make_conf.sh:ro a2-snort:local /make_conf.sh > snort/snort.conf
snort_replay () {   # snort_replay <test> <pcap>
  mkdir -p results/snort/$1
  docker run --rm --network none -v "$PWD/$2:/in.pcap:ro" -v "$PWD/snort/snort.conf:/etc/snort/a2.conf:ro" \
    -v "$PWD/snort/rules:/rules:ro" -v "$PWD/results/snort/$1:/out" a2-snort:local \
    snort -q -N -k none -c /etc/snort/a2.conf -r /in.pcap -A fast -l /out
}
```

| Test | Snort (class configuration) | Allowlist monitor |
|---|---|---|
| T1 | 0 alerts on the legitimate Modbus traffic; 1,086 TCP stream alerts, mostly .251 replying to scans by student VMs; no scan alerts; 2.7 s | 0; 17 notices; 32 s |
| T2, T7 | 19 of 19 each (1 Quickdraw FC 43, 18 Modbus-preprocessor "reserved function code" FC 90) | 19 of 19 each |
| T3 | 32 of 259 requests; not blinded by the malformed request | 259 of 259 |
| T6 | Detected | Detected |
| T8 | Not detected | Port_Scan |
| T9–T11 | Not detected | Detected |
| T12 | Detected (ARP cache overwrite) | MAC_Change |
