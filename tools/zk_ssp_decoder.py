#!/usr/bin/env python3
"""
zk_ssp_decoder.py
------------------
Parses NirSoft SmartSniff (.ssp) capture files and decodes the ZKTeco/ZKSoftware
"ZK" TCP protocol (port 4370) used by fingerprint/RFID attendance & access-control
terminals -- the same protocol implemented by the `pyzk` library.

USAGE
    python3 zk_ssp_decoder.py capture1.ssp [capture2.ssp ...]
    python3 zk_ssp_decoder.py capture.ssp --events-only
    python3 zk_ssp_decoder.py capture.ssp --json out.json
    python3 zk_ssp_decoder.py capture.ssp --raw            # dump every IP packet, no ZK decode

WHAT IT DOES
    1. Parses the .ssp container format (magic "SMSNF200", then per-packet
       records: marker/length/FILETIME timestamp/src+dst MAC/raw IPv4 packet).
    2. Parses IPv4 + TCP headers.
    3. Reassembles ZK protocol frames out of the TCP payload bytes
       (magic 50 50 82 7d + u32 length + 8-byte header + data).
    4. Decodes the 8-byte ZK header (command, checksum, session_id, reply_id).
    5. Specially decodes CMD_REG_EVENT (500) real-time attendance/access
       event pushes: user_id, verify method, punch/state, device timestamp.

Notes / caveats:
    - The .ssp record framing was reverse engineered from sample captures;
      if a file doesn't parse cleanly it may be a different SmartSniff
      version/export mode.
    - ZK command IDs and the CMD_REG_EVENT payload layout match the
      widely-used `pyzk` open source library's conventions.
"""

import argparse
import datetime
import json
import struct
import sys

# --------------------------------------------------------------------------
# .ssp container parsing
# --------------------------------------------------------------------------

SSP_MAGIC = b"SMSNF200"


def read_ssp(path):
    """Return (local_ip_str, [packet, ...]) where each packet is a dict."""
    with open(path, "rb") as f:
        data = f.read()

    if data[0:8] != SSP_MAGIC:
        raise ValueError(f"{path}: not a recognized .ssp file (bad magic)")

    off = 8
    _version = struct.unpack_from("<H", data, off)[0]
    off += 2
    local_ip = data[off:off + 4]
    off += 4

    packets = []
    n = len(data)
    while off + 6 <= n:
        marker = struct.unpack_from("<H", data, off)[0]
        plen = struct.unpack_from("<I", data, off + 2)[0]
        off += 6

        if off + 8 + 6 + 6 + plen > n:
            break  # truncated / trailing garbage

        ts_raw = struct.unpack_from("<Q", data, off)[0]
        off += 8
        dst_mac = data[off:off + 6]
        off += 6
        src_mac = data[off:off + 6]
        off += 6
        l3 = data[off:off + plen]
        off += plen

        packets.append({
            "marker": marker,
            "ts_raw": ts_raw,
            "dst_mac": dst_mac,
            "src_mac": src_mac,
            "l3": l3,
        })

    return ".".join(str(b) for b in local_ip), packets


def filetime_to_dt(ft):
    """Windows FILETIME (100ns ticks since 1601-01-01) -> datetime, or None."""
    try:
        return datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ft / 10)
    except (OverflowError, OSError, ValueError):
        return None


def mac_str(b):
    return ":".join("%02x" % x for x in b)


# --------------------------------------------------------------------------
# IPv4 / TCP parsing
# --------------------------------------------------------------------------

def parse_ip(l3):
    if len(l3) < 20:
        return None
    ver_ihl = l3[0]
    ihl = (ver_ihl & 0x0F) * 4
    if len(l3) < ihl:
        return None
    total_len = struct.unpack_from(">H", l3, 2)[0]
    proto = l3[9]
    src = ".".join(str(x) for x in l3[12:16])
    dst = ".".join(str(x) for x in l3[16:20])
    return {
        "ihl": ihl,
        "total_len": total_len,
        "proto": proto,
        "src": src,
        "dst": dst,
        "payload": l3[ihl:],
    }


def parse_tcp(payload):
    if len(payload) < 20:
        return None
    sport, dport, seq, ack, offres, flags = struct.unpack_from(">HHIIBB", payload, 0)
    doff = (offres >> 4) * 4
    if doff < 20 or doff > len(payload):
        doff = 20
    return {
        "sport": sport,
        "dport": dport,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "data": payload[doff:],
    }


TCP_FLAG_NAMES = [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH")]


def tcp_flags_str(flags):
    return "/".join(name for bit, name in TCP_FLAG_NAMES if flags & bit) or "-"


IP_PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP"}

# --------------------------------------------------------------------------
# ZK protocol
# --------------------------------------------------------------------------

ZK_PREFIX = b"\x50\x50\x82\x7d"
ZK_PORT = 4370

ZK_CMDS = {
    9: "CMD_USERTEMP_RRQ", 10: "CMD_USERTEMP_WRQ", 11: "CMD_OPTIONS_RRQ",
    12: "CMD_OPTIONS_WRQ", 13: "CMD_ATTLOG_RRQ", 14: "CMD_CLEAR_DATA",
    15: "CMD_CLEAR_ATTLOG", 18: "CMD_DELETE_USER", 19: "CMD_DELETE_USERTEMP",
    20: "CMD_CLEAR_ADMIN", 21: "CMD_USERGRP_RRQ", 22: "CMD_USERGRP_WRQ",
    23: "CMD_USERTZ_RRQ", 24: "CMD_USERTZ_WRQ", 25: "CMD_GRPTZ_RRQ",
    26: "CMD_GRPTZ_WRQ", 27: "CMD_TZ_RRQ", 28: "CMD_TZ_WRQ", 29: "CMD_ULG_RRQ",
    30: "CMD_ULG_WRQ", 31: "CMD_UNLOCK", 32: "CMD_CLEAR_ACC", 33: "CMD_CLEAR_OPLOG",
    34: "CMD_OPLOG_RRQ", 50: "CMD_GET_FREE_SIZES", 57: "CMD_ENABLE_CLOCK",
    60: "CMD_STARTVERIFY", 61: "CMD_STARTENROLL", 62: "CMD_CANCELCAPTURE",
    64: "CMD_STATE_RRQ", 66: "CMD_WRITE_LCD", 67: "CMD_CLEAR_LCD",
    69: "CMD_GET_PINWIDTH", 70: "CMD_SMS_WRQ", 71: "CMD_SMS_RRQ",
    72: "CMD_DELETE_SMS", 73: "CMD_UDATA_WRQ", 74: "CMD_DELETE_UDATA",
    75: "CMD_DOORSTATE_RRQ", 76: "CMD_WRITE_MIFARE", 78: "CMD_EMPTY_MIFARE",
    79: "CMD_VERIFY_WRQ", 201: "CMD_GET_TIME", 202: "CMD_SET_TIME",
    500: "CMD_REG_EVENT", 501: "CMD_OPTIONS_RRQ_EXT",
    1000: "CMD_CONNECT", 1001: "CMD_EXIT", 1002: "CMD_ENABLEDEVICE",
    1003: "CMD_DISABLEDEVICE", 1004: "CMD_RESTART", 1005: "CMD_POWEROFF",
    1006: "CMD_SLEEP", 1007: "CMD_RESUME", 1009: "CMD_CAPTUREFINGER",
    1011: "CMD_TEST_TEMP", 1012: "CMD_CAPTUREIMAGE", 1013: "CMD_REFRESHDATA",
    1014: "CMD_REFRESHOPTION", 1017: "CMD_TESTVOICE", 1100: "CMD_GET_VERSION",
    1101: "CMD_CHANGE_SPEED", 1102: "CMD_AUTH", 1500: "CMD_PREPARE_DATA",
    1501: "CMD_DATA", 1502: "CMD_FREE_DATA", 1503: "CMD_PREPARE_BUFFER",
    1504: "CMD_READ_BUFFER",
    2000: "CMD_ACK_OK", 2001: "CMD_ACK_ERROR", 2002: "CMD_ACK_DATA",
    2003: "CMD_ACK_RETRY", 2004: "CMD_ACK_REPEAT", 2005: "CMD_ACK_UNAUTH",
    0xFFFF: "CMD_ACK_UNKNOWN", 0xFFFD: "CMD_ACK_ERROR_CMD",
    0xFFFC: "CMD_ACK_ERROR_INIT", 0xFFFB: "CMD_ACK_ERROR_DATA",
}

VERIFY_METHODS = {0: "password", 1: "fingerprint", 2: "card", 4: "face"}
PUNCH_STATES = {
    0: "Check-In (IN)", 1: "Check-Out (OUT)", 2: "Break-Out",
    3: "Break-In", 4: "OT-In", 5: "OT-Out", 255: "unused/not set",
}


def cmd_name(cmd):
    return ZK_CMDS.get(cmd, f"0x{cmd:04x}")


def split_zk_frames(buf):
    """Split a raw TCP-payload byte string into ZK frames.

    Returns a list of (kind, bytes) tuples where kind is one of:
      'ZK'         -- a complete ZK frame's *payload* (after the 4B magic + 4B length)
      'RAW'        -- non-ZK bytes found between/around frames (e.g. plain-text
                       continuation data for very large transfers, or junk)
      'INCOMPLETE' -- a ZK frame whose declared length extends past the
                       available bytes (frame is split across TCP segments)
    """
    frames = []
    i, n = 0, len(buf)
    while i < n:
        idx = buf.find(ZK_PREFIX, i)
        if idx == -1:
            if i < n:
                frames.append(("RAW", buf[i:]))
            break
        if idx > i:
            frames.append(("RAW", buf[i:idx]))
        if idx + 8 > n:
            frames.append(("RAW", buf[idx:]))
            break
        size = struct.unpack_from("<I", buf, idx + 4)[0]
        start, end = idx + 8, idx + 8 + size
        if end > n:
            frames.append(("INCOMPLETE", buf[idx:]))
            break
        frames.append(("ZK", buf[start:end]))
        i = end
    return frames


def decode_zk_header(payload):
    """payload = full ZK frame payload (header + data). Returns dict or None."""
    if len(payload) < 8:
        return None
    command, checksum, session_id, reply_id = struct.unpack_from("<4H", payload, 0)
    return {
        "command": command,
        "command_name": cmd_name(command),
        "checksum": checksum,
        "session_id": session_id,
        "reply_id": reply_id,
        "data": payload[8:],
    }


def decode_time_hex(b6):
    year, month, day, hour, minute, second = b6[0], b6[1], b6[2], b6[3], b6[4], b6[5]
    try:
        return f"{2000 + year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{second:02d}"
    except Exception:
        return None


def decode_reg_event(data):
    """Decode a CMD_REG_EVENT (500) push payload: user id + punch + time.

    Layout (36 bytes, matches the pyzk live-capture convention):
        [0:24]  ASCII user id, NUL padded
        [24]    verify method  (0 password / 1 fingerprint / 2 card / 4 face)
        [25]    punch/state    (0 in / 1 out / 2 break-out / 3 break-in / ... / 255 unused)
        [26:32] device timestamp: year-2000, month, day, hour, min, sec
        [32:36] reserved
    """
    if len(data) < 32:
        return None
    uid = data[0:24].split(b"\x00")[0].decode("latin1", errors="replace")
    status = data[24]
    punch = data[25]
    timehex = data[26:32]
    return {
        "user_id": uid,
        "verify_method": status,
        "verify_method_name": VERIFY_METHODS.get(status, f"unknown({status})"),
        "punch": punch,
        "punch_name": PUNCH_STATES.get(punch, f"unknown({punch})"),
        "device_time": decode_time_hex(timehex),
        "trailing_hex": data[32:].hex(),
    }


# --------------------------------------------------------------------------
# Top-level driver
# --------------------------------------------------------------------------

def iter_tcp_zk_packets(packets):
    """Yield (index, ts_dt, ip, tcp) for every TCP packet touching the ZK port."""
    for i, pkt in enumerate(packets):
        ip = parse_ip(pkt["l3"])
        if not ip or ip["proto"] != 6:
            continue
        tcp = parse_tcp(ip["payload"])
        if not tcp:
            continue
        if tcp["sport"] != ZK_PORT and tcp["dport"] != ZK_PORT:
            continue
        yield i, filetime_to_dt(pkt["ts_raw"]), ip, tcp


def analyze_file(path, events_only=False, show_raw=False, out_records=None):
    print("=" * 100)
    print(path)
    local_ip, packets = read_ssp(path)
    print(f"local capture host ip: {local_ip}   total packets: {len(packets)}")

    if show_raw:
        for i, pkt in enumerate(packets):
            ip = parse_ip(pkt["l3"])
            ts = filetime_to_dt(pkt["ts_raw"])
            if not ip:
                print(f"[{i}] {ts}  <unparsed L3, {len(pkt['l3'])} bytes>")
                continue
            proto = IP_PROTO_NAMES.get(ip["proto"], str(ip["proto"]))
            line = f"[{i}] {ts}  {ip['src']} -> {ip['dst']}  {proto}  len={ip['total_len']}"
            if ip["proto"] == 6:
                tcp = parse_tcp(ip["payload"])
                if tcp:
                    line += (f"  {tcp['sport']}->{tcp['dport']} "
                             f"flags={tcp_flags_str(tcp['flags'])} datalen={len(tcp['data'])}")
            print(line)
        return

    for i, ts, ip, tcp in iter_tcp_zk_packets(packets):
        if not tcp["data"]:
            continue
        direction = "DEVICE->PC" if tcp["sport"] == ZK_PORT else "PC->DEVICE"
        for kind, fdata in split_zk_frames(tcp["data"]):
            if kind != "ZK":
                if not events_only and fdata.strip(b"\x00"):
                    print(f"[pkt{i}] {ts} {ip['src']}->{ip['dst']} {direction} "
                          f"[{kind}] {len(fdata)} bytes: {fdata[:64].hex()}")
                continue

            hdr = decode_zk_header(fdata)
            if not hdr:
                continue

            is_event = hdr["command"] == 500 and len(hdr["data"]) >= 32

            if events_only and not is_event:
                continue

            line = (f"[pkt{i}] {ts} {ip['src']}->{ip['dst']} {direction}  "
                     f"cmd={hdr['command']} ({hdr['command_name']})  "
                     f"session={hdr['session_id']} reply={hdr['reply_id']} "
                     f"datalen={len(hdr['data'])}")
            print(line)

            record = {
                "file": path, "packet_index": i, "timestamp": str(ts),
                "src": ip["src"], "dst": ip["dst"], "direction": direction,
                "command": hdr["command"], "command_name": hdr["command_name"],
                "session_id": hdr["session_id"], "reply_id": hdr["reply_id"],
                "data_hex": hdr["data"].hex(),
            }

            if is_event:
                ev = decode_reg_event(hdr["data"])
                if ev:
                    print(f"          -> EVENT  user_id={ev['user_id']!r}  "
                          f"verify={ev['verify_method']} ({ev['verify_method_name']})  "
                          f"punch={ev['punch']} ({ev['punch_name']})  "
                          f"device_time={ev['device_time']}")
                    record["event"] = ev
            elif not events_only and hdr["data"]:
                # opportunistically show printable ASCII payloads (options, version strings, etc.)
                try:
                    txt = hdr["data"].decode("latin1")
                    if txt[:40] and all(32 <= ord(c) < 127 or c in "\r\n" for c in txt[:40]):
                        print(f"          ascii: {txt[:160]!r}")
                except Exception:
                    pass

            if out_records is not None:
                out_records.append(record)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                  formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+", help=".ssp capture file(s) to decode")
    ap.add_argument("--events-only", action="store_true",
                     help="only print CMD_REG_EVENT (500) attendance/access events")
    ap.add_argument("--raw", action="store_true",
                     help="dump every IP/TCP packet without ZK decoding (for debugging)")
    ap.add_argument("--json", metavar="FILE",
                     help="also write decoded ZK records to a JSON file")
    args = ap.parse_args()

    out_records = [] if args.json else None

    for path in args.files:
        try:
            analyze_file(path, events_only=args.events_only, show_raw=args.raw,
                         out_records=out_records)
        except Exception as e:
            print(f"!! failed to parse {path}: {e}", file=sys.stderr)

    if args.json:
        with open(args.json, "w") as f:
            json.dump(out_records, f, indent=2)
        print(f"\nWrote {len(out_records)} decoded ZK records to {args.json}")


if __name__ == "__main__":
    main()
