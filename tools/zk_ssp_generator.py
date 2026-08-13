#!/usr/bin/env python3
"""
zk_ssp_generator.py
--------------------
Generates synthetic NirSoft SmartSniff (.ssp) capture files that replay a
ZKTeco/ZKSoftware "ZK" protocol attendance event (CMD_REG_EVENT, cmd=500),
using the same IPs/MACs seen in real captures but with a randomized user id,
timestamp, and check-in/check-out state. Meant to feed test data into your
own attendance software so you don't have to walk up to the real device
every time you want to test.

Output files are byte-compatible with `zk_ssp_decoder.py` (and with
SmartSniff itself, structurally).

USAGE
    # one "entering" event, one "exiting" event, random user ids
    python3 zk_ssp_generator.py --type enter -o test_enter.ssp
    python3 zk_ssp_generator.py --type exit  -o test_exit.ssp

    # generate a batch: 20 files, random mix of enter/exit, random ids
    python3 zk_ssp_generator.py --type random --count 20 --out-dir ./test_data

    # pin things down for repeatable tests
    python3 zk_ssp_generator.py --type enter --user-id 24411 --seed 42 -o fixed.ssp

    # verify what you generated
    python3 zk_ssp_decoder.py test_enter.ssp --events-only

DEFAULT NETWORK PROFILE (matches the real captures you shared)
    local PC   : 192.168.1.10   mac bc:ae:c5:24:ec:c9
    device .201: 192.168.1.201  mac 00:17:61:12:d2:4a   (default "enter" device)
    device .202: 192.168.1.202  mac 00:17:61:12:d2:2a   (default "exit" device)
All overridable via CLI flags.
"""

import argparse
import datetime
import os
import random
import struct
import sys

# --------------------------------------------------------------------------
# Network profile defaults (taken from the real captures)
# --------------------------------------------------------------------------

LOCAL_IP = "192.168.1.10"
LOCAL_MAC = "bc:ae:c5:24:ec:c9"

DEFAULT_ENTER_DEVICE_IP = "192.168.1.201"
DEFAULT_ENTER_DEVICE_MAC = "00:17:61:12:d2:4a"

DEFAULT_EXIT_DEVICE_IP = "192.168.1.202"
DEFAULT_EXIT_DEVICE_MAC = "00:17:61:12:d2:2a"

ZK_PORT = 4370
ZK_PREFIX = b"\x50\x50\x82\x7d"

VERIFY_FINGERPRINT = 1
PUNCH_CHECKIN = 0
PUNCH_CHECKOUT = 1


def mac_to_bytes(mac_str):
    return bytes(int(x, 16) for x in mac_str.split(":"))


def ip_to_bytes(ip_str):
    return bytes(int(x) for x in ip_str.split("."))


# --------------------------------------------------------------------------
# Checksums / header builders
# --------------------------------------------------------------------------

def checksum16(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ip_header(src_ip, dst_ip, payload_len, proto, ttl, ip_id, flags_frag=0x0000):
    ver_ihl = 0x45
    tos = 0
    total_len = 20 + payload_len
    header = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl, tos, total_len, ip_id, flags_frag, ttl, proto, 0,
        ip_to_bytes(src_ip), ip_to_bytes(dst_ip),
    )
    csum = checksum16(header)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl, tos, total_len, ip_id, flags_frag, ttl, proto, csum,
        ip_to_bytes(src_ip), ip_to_bytes(dst_ip),
    )
    return header


def build_tcp_header(src_ip, dst_ip, sport, dport, seq, ack, flags, payload, window=0x2000):
    doff_res = (5 << 4)
    urg_ptr = 0
    header_no_csum = struct.pack(
        "!HHIIBBHHH", sport, dport, seq, ack, doff_res, flags, window, 0, urg_ptr
    )
    pseudo = struct.pack(
        "!4s4sBBH", ip_to_bytes(src_ip), ip_to_bytes(dst_ip), 0, 6, len(header_no_csum) + len(payload)
    )
    csum = checksum16(pseudo + header_no_csum + payload)
    header = struct.pack(
        "!HHIIBBHHH", sport, dport, seq, ack, doff_res, flags, window, csum, urg_ptr
    )
    return header


TCP_ACK = 0x10
TCP_PSH_ACK = 0x18


def build_tcp_packet(src_ip, dst_ip, sport, dport, seq, ack, flags, payload, ttl, ip_id):
    tcp_hdr = build_tcp_header(src_ip, dst_ip, sport, dport, seq, ack, flags, payload)
    ip_hdr = build_ip_header(src_ip, dst_ip, len(tcp_hdr) + len(payload), 6, ttl, ip_id)
    return ip_hdr + tcp_hdr + payload


# --------------------------------------------------------------------------
# ZK protocol frame builders
# --------------------------------------------------------------------------

def zk_frame(command, session_id, reply_id, data=b""):
    checksum = 0  # devices/clients don't seem to validate this strictly in these captures
    header = struct.pack("<4H", command, checksum, session_id, reply_id)
    body = header + data
    return ZK_PREFIX + struct.pack("<I", len(body)) + body


def encode_time_hex(dt):
    return bytes([dt.year - 2000, dt.month, dt.day, dt.hour, dt.minute, dt.second])


def build_reg_event_payload(user_id, verify_method, punch, dt):
    uid_field = user_id.encode("latin1")[:24].ljust(24, b"\x00")
    return uid_field + bytes([verify_method, punch]) + encode_time_hex(dt) + b"\x00\x00\x00\x00"


def build_lcd_confirm_payload(user_id):
    # matches the 28-byte "150" (0x96) write-confirmation payload observed in captures:
    # user id (24 bytes, NUL padded) + 2 filler bytes + trailer "6f 00 00"
    uid_field = user_id.encode("latin1")[:24].ljust(24, b"\x00")
    return uid_field + b"\x00\x00\x6f\x00\x00"


# --------------------------------------------------------------------------
# .ssp file writer
# --------------------------------------------------------------------------

SSP_MAGIC = b"SMSNF200"
WINDOWS_EPOCH = datetime.datetime(1601, 1, 1)


def dt_to_filetime(dt):
    delta = dt - WINDOWS_EPOCH
    return int(delta.total_seconds() * 10_000_000)


class SspWriter:
    def __init__(self, local_ip):
        self.local_ip = local_ip
        self.records = []

    def add_packet(self, ts_dt, src_mac, dst_mac, ip_packet_bytes):
        marker = 0x0018
        length = len(ip_packet_bytes)
        ftime = dt_to_filetime(ts_dt)
        rec = struct.pack("<HI", marker, length)
        rec += struct.pack("<Q", ftime)
        rec += mac_to_bytes(src_mac)
        rec += mac_to_bytes(dst_mac)
        rec += ip_packet_bytes
        self.records.append(rec)

    def write(self, path):
        with open(path, "wb") as f:
            f.write(SSP_MAGIC)
            f.write(struct.pack("<H", 4))
            f.write(ip_to_bytes(self.local_ip))
            for rec in self.records:
                f.write(rec)


# --------------------------------------------------------------------------
# TCP session helper: keeps seq/ack numbers self-consistent
# --------------------------------------------------------------------------

class FakeTcpSession:
    """One TCP connection local_ip:local_port <-> device_ip:4370, mid-stream
    (matches the real captures, which don't show the 3-way handshake for the
    live-event connection -- it's already established)."""

    def __init__(self, writer, local_ip, local_mac, local_port,
                 device_ip, device_mac, seed_rng):
        self.writer = writer
        self.local_ip, self.local_mac, self.local_port = local_ip, local_mac, local_port
        self.device_ip, self.device_mac = device_ip, device_mac
        self.local_seq = seed_rng.randint(0x10000000, 0xFFFF0000)
        self.device_seq = seed_rng.randint(0x10000000, 0xFFFF0000)
        self.ip_id_local = seed_rng.randint(1, 0x7FFF)
        self.ip_id_device = seed_rng.randint(1, 0x7FFF)

    def _next_ip_id(self, from_local):
        if from_local:
            self.ip_id_local = (self.ip_id_local + 1) & 0xFFFF
            return self.ip_id_local
        else:
            self.ip_id_device = (self.ip_id_device + 1) & 0xFFFF
            return self.ip_id_device

    def device_to_local(self, ts_dt, zk_bytes):
        pkt = build_tcp_packet(
            self.device_ip, self.local_ip, ZK_PORT, self.local_port,
            self.device_seq, self.local_seq, TCP_PSH_ACK, zk_bytes,
            ttl=64, ip_id=self._next_ip_id(False),
        )
        self.writer.add_packet(ts_dt, self.device_mac, self.local_mac, pkt)
        self.device_seq += len(zk_bytes)

    def local_to_device(self, ts_dt, zk_bytes):
        pkt = build_tcp_packet(
            self.local_ip, self.device_ip, self.local_port, ZK_PORT,
            self.local_seq, self.device_seq, TCP_PSH_ACK, zk_bytes,
            ttl=128, ip_id=self._next_ip_id(True),
        )
        self.writer.add_packet(ts_dt, self.local_mac, self.device_mac, pkt)
        self.local_seq += len(zk_bytes)

    def pure_ack(self, ts_dt, from_local):
        if from_local:
            pkt = build_tcp_packet(
                self.local_ip, self.device_ip, self.local_port, ZK_PORT,
                self.local_seq, self.device_seq, TCP_ACK, b"",
                ttl=128, ip_id=self._next_ip_id(True),
            )
            self.writer.add_packet(ts_dt, self.local_mac, self.device_mac, pkt)
        else:
            pkt = build_tcp_packet(
                self.device_ip, self.local_ip, ZK_PORT, self.local_port,
                self.device_seq, self.local_seq, TCP_ACK, b"",
                ttl=64, ip_id=self._next_ip_id(False),
            )
            self.writer.add_packet(ts_dt, self.device_mac, self.local_mac, pkt)


# --------------------------------------------------------------------------
# Scenario builder: replays the enter/exit event flow seen in real captures
# --------------------------------------------------------------------------

def build_event_capture(out_path, event_type, user_id, dt, device_ip, device_mac,
                         verify_method=VERIFY_FINGERPRINT, punch=None, rng=None):
    rng = rng or random.Random()
    if punch is None:
        punch = PUNCH_CHECKIN if event_type == "enter" else PUNCH_CHECKOUT

    writer = SspWriter(LOCAL_IP)
    local_port = rng.randint(49152, 65000)
    sess = FakeTcpSession(writer, LOCAL_IP, LOCAL_MAC, local_port,
                           device_ip, device_mac, rng)
    session_id = rng.randint(1, 65000)
    t = dt

    def tick(seconds=0.0, ms_jitter=40):
        nonlocal t
        t = t + datetime.timedelta(seconds=seconds, milliseconds=rng.randint(0, ms_jitter))
        return t

    # 1. device pushes the live event (this is the packet your software cares about)
    event_payload = build_reg_event_payload(user_id, verify_method, punch, dt)
    sess.device_to_local(tick(), zk_frame(500, 1, 0, event_payload))

    # 2. PC acknowledges
    sess.local_to_device(tick(0.01), zk_frame(2000, session_id, 0))

    # 3. PC confirms/writes back a handful of times (matches the repeated
    #    "150" writes observed in real captures while the terminal displays
    #    the result), device ack's each with cmd 0x1381
    reply = 120 + rng.randint(0, 5)
    for _ in range(6):
        reply += 1
        sess.local_to_device(tick(0.04), zk_frame(150, session_id, reply,
                                                     build_lcd_confirm_payload(user_id)))
        sess.device_to_local(tick(0.0, 5), zk_frame(4993, session_id, reply))

    # 4. clear LCD
    reply += 1
    sess.local_to_device(tick(0.1), zk_frame(67, session_id, reply))
    sess.device_to_local(tick(0.0, 5), zk_frame(0xFFFF, session_id, reply))

    # 5. write result message to the terminal screen
    reply += 1
    msg = f"Welcome / {'Entering' if event_type == 'enter' else 'Exiting'} OK".encode("latin1")
    sess.local_to_device(tick(0.05), zk_frame(10050, session_id, reply, b"\x1e\x02\x06" + msg + b"\x00"))
    sess.device_to_local(tick(0.0, 5), zk_frame(2000, session_id, reply))

    # 6. refresh data
    reply += 1
    sess.local_to_device(tick(0.05), zk_frame(1013, session_id, reply))
    sess.device_to_local(tick(0.0, 5), zk_frame(2000, session_id, reply))

    writer.write(out_path)
    return out_path


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def random_user_id(rng, digits=5):
    lo = 10 ** (digits - 1)
    hi = 10 ** digits - 1
    return str(rng.randint(lo, hi))


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                  formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--type", choices=["enter", "exit", "random"], default="random",
                     help="which event to generate (default: random mix, only used with --count)")
    ap.add_argument("--count", type=int, default=1, help="how many files to generate")
    ap.add_argument("-o", "--output", help="output file path (single file only)")
    ap.add_argument("--out-dir", default=".", help="output directory for batch generation")
    ap.add_argument("--filename-prefix", default="synthetic", help="prefix for batch filenames")
    ap.add_argument("--user-id", help="fixed user id (default: random per file)")
    ap.add_argument("--user-id-digits", type=int, default=5)
    ap.add_argument("--verify-method", type=int, default=VERIFY_FINGERPRINT,
                     help="0=password 1=fingerprint 2=card 4=face (default 1)")
    ap.add_argument("--punch", type=int, default=None,
                     help="override punch/state byte explicitly (default: 0 for enter, 1 for exit)")
    ap.add_argument("--enter-device-ip", default=DEFAULT_ENTER_DEVICE_IP)
    ap.add_argument("--enter-device-mac", default=DEFAULT_ENTER_DEVICE_MAC)
    ap.add_argument("--exit-device-ip", default=DEFAULT_EXIT_DEVICE_IP)
    ap.add_argument("--exit-device-mac", default=DEFAULT_EXIT_DEVICE_MAC)
    ap.add_argument("--start-time", default=None,
                     help="ISO datetime for the first event (default: now). "
                          "Later events in a batch are spaced a few minutes apart.")
    ap.add_argument("--seed", type=int, default=None, help="RNG seed for reproducible output")
    args = ap.parse_args()

    rng = random.Random(args.seed)

    if args.start_time:
        base_dt = datetime.datetime.fromisoformat(args.start_time)
    else:
        base_dt = datetime.datetime.now()

    if args.count == 1 and args.output:
        etype = args.type if args.type != "random" else rng.choice(["enter", "exit"])
        uid = args.user_id or random_user_id(rng, args.user_id_digits)
        dev_ip = args.enter_device_ip if etype == "enter" else args.exit_device_ip
        dev_mac = args.enter_device_mac if etype == "enter" else args.exit_device_mac
        build_event_capture(args.output, etype, uid, base_dt, dev_ip, dev_mac,
                             verify_method=args.verify_method, punch=args.punch, rng=rng)
        print(f"wrote {args.output}  ({etype}, user_id={uid}, device={dev_ip}, time={base_dt})")
        return

    os.makedirs(args.out_dir, exist_ok=True)
    for i in range(args.count):
        etype = args.type if args.type != "random" else rng.choice(["enter", "exit"])
        uid = args.user_id or random_user_id(rng, args.user_id_digits)
        dev_ip = args.enter_device_ip if etype == "enter" else args.exit_device_ip
        dev_mac = args.enter_device_mac if etype == "enter" else args.exit_device_mac
        dt = base_dt + datetime.timedelta(minutes=2 * i, seconds=rng.randint(0, 30))
        fname = f"{args.filename_prefix}_{i:03d}_{etype}_{uid}.ssp"
        path = os.path.join(args.out_dir, fname)
        build_event_capture(path, etype, uid, dt, dev_ip, dev_mac,
                             verify_method=args.verify_method, punch=args.punch, rng=rng)
        print(f"wrote {path}  ({etype}, user_id={uid}, device={dev_ip}, time={dt})")


if __name__ == "__main__":
    main()
