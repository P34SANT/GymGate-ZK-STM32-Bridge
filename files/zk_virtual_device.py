#!/usr/bin/env python3
"""
zk_virtual_device.py
---------------------
A fake ZKTeco/ZKSoftware "ZK" protocol device (fingerprint/RFID attendance
terminal). It listens on TCP port 4370 on the same IP(s) your real devices
use, logs every command your software sends, auto-acknowledges like a real
terminal would, and lets you *push* live check-in/check-out events from an
interactive terminal prompt -- so you can test your software without
walking up to actual hardware.

Pairs with setup_virtual_lan.sh, which makes 192.168.1.201 / .202 (or
whatever you choose) exist locally on this machine so your software's
hardcoded IPs resolve here.

QUICK START
    # 1) make the device IPs exist locally (Linux, needs root):
    sudo ./setup_virtual_lan.sh up

    # 2) run the virtual device (also needs root, since it binds to those IPs):
    sudo python3 zk_virtual_device.py

    # 3) point your software at 192.168.1.201:4370 / 192.168.1.202:4370
    #    as if they were the real terminals.

    # 4) at the "zk>" prompt, trigger events:
    zk> send enter 24411
    zk> send exit 10099
    zk> send event 55555 punch=2 verify=2          # custom punch/verify code
    zk> clients
    zk> help
    zk> quit

If you don't want to mess with virtual interfaces, you can also just run:
    python3 zk_virtual_device.py --enter-ip 127.0.0.1 --exit-ip 127.0.0.1 \\
        --enter-port 5201 --exit-port 5202
and point your software at those instead.
"""

import argparse
import datetime
import socket
import struct
import sys
import threading
import time

# --------------------------------------------------------------------------
# ZK protocol constants / helpers (same as zk_ssp_decoder.py / generator)
# --------------------------------------------------------------------------

ZK_PREFIX = b"\x50\x50\x82\x7d"

ZK_CMDS = {
    9: "CMD_USERTEMP_RRQ", 10: "CMD_USERTEMP_WRQ", 11: "CMD_OPTIONS_RRQ",
    12: "CMD_OPTIONS_WRQ", 13: "CMD_ATTLOG_RRQ", 14: "CMD_CLEAR_DATA",
    15: "CMD_CLEAR_ATTLOG", 18: "CMD_DELETE_USER", 19: "CMD_DELETE_USERTEMP",
    20: "CMD_CLEAR_ADMIN", 31: "CMD_UNLOCK", 50: "CMD_GET_FREE_SIZES",
    57: "CMD_ENABLE_CLOCK", 60: "CMD_STARTVERIFY", 61: "CMD_STARTENROLL",
    62: "CMD_CANCELCAPTURE", 64: "CMD_STATE_RRQ", 66: "CMD_WRITE_LCD",
    67: "CMD_CLEAR_LCD", 69: "CMD_GET_PINWIDTH", 79: "CMD_VERIFY_WRQ",
    150: "CMD_WRITE_MSG(150)", 201: "CMD_GET_TIME", 202: "CMD_SET_TIME",
    500: "CMD_REG_EVENT", 501: "CMD_OPTIONS_RRQ_EXT",
    1000: "CMD_CONNECT", 1001: "CMD_EXIT", 1002: "CMD_ENABLEDEVICE",
    1003: "CMD_DISABLEDEVICE", 1004: "CMD_RESTART", 1013: "CMD_REFRESHDATA",
    1100: "CMD_GET_VERSION", 1102: "CMD_AUTH", 1500: "CMD_PREPARE_DATA",
    1501: "CMD_DATA", 1502: "CMD_FREE_DATA",
    2000: "CMD_ACK_OK", 2001: "CMD_ACK_ERROR", 2005: "CMD_ACK_UNAUTH",
    10050: "CMD_WRITE_LCD_MSG(10050)",
    0xFFFF: "CMD_ACK_UNKNOWN",
}

VERIFY_METHODS = {0: "password", 1: "fingerprint", 2: "card", 4: "face"}
PUNCH_STATES = {
    0: "Check-In (IN)", 1: "Check-Out (OUT)", 2: "Break-Out",
    3: "Break-In", 4: "OT-In", 5: "OT-Out", 255: "unused/not set",
}


def cmd_name(cmd):
    return ZK_CMDS.get(cmd, f"0x{cmd:04x}")


def zk_frame(command, session_id, reply_id, data=b""):
    header = struct.pack("<4H", command, 0, session_id, reply_id)
    body = header + data
    return ZK_PREFIX + struct.pack("<I", len(body)) + body


def split_zk_frames(buf):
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
            frames.append(("INCOMPLETE", buf[idx:]))
            break
        size = struct.unpack_from("<I", buf, idx + 4)[0]
        start, end = idx + 8, idx + 8 + size
        if end > n:
            frames.append(("INCOMPLETE", buf[idx:]))
            break
        frames.append(("ZK", buf[start:end]))
        i = end
    return frames, buf[i:] if i < n else b""


def decode_zk_header(payload):
    if len(payload) < 8:
        return None
    command, checksum, session_id, reply_id = struct.unpack_from("<4H", payload, 0)
    return {"command": command, "session_id": session_id, "reply_id": reply_id,
            "data": payload[8:]}


def encode_time_hex(dt):
    return bytes([dt.year - 2000, dt.month, dt.day, dt.hour, dt.minute, dt.second])


def build_reg_event_payload(user_id, verify_method, punch, dt):
    uid_field = str(user_id).encode("latin1")[:24].ljust(24, b"\x00")
    return uid_field + bytes([verify_method, punch]) + encode_time_hex(dt) + b"\x00\x00\x00\x00"


# --------------------------------------------------------------------------
# logging
# --------------------------------------------------------------------------

_log_lock = threading.Lock()


def log(msg):
    ts = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]
    with _log_lock:
        # \r + padding keeps the "zk> " prompt from getting mangled
        sys.stdout.write(f"\r{' ' * 80}\r[{ts}] {msg}\nzk> ")
        sys.stdout.flush()


# --------------------------------------------------------------------------
# client connection handling
# --------------------------------------------------------------------------

class ClientConn:
    def __init__(self, sock, addr, label):
        self.sock = sock
        self.addr = addr
        self.label = label          # "enter" / "exit" / whatever role this listener has
        self.session_id = 0
        self.alive = True
        self.lock = threading.Lock()

    def send_frame(self, command, reply_id, data=b""):
        frame = zk_frame(command, self.session_id, reply_id, data)
        try:
            with self.lock:
                self.sock.sendall(frame)
            log(f"[SEND -> {self.addr[0]}:{self.addr[1]} ({self.label})] "
                f"cmd={command} ({cmd_name(command)}) reply={reply_id} datalen={len(data)}")
        except OSError as e:
            log(f"[SEND FAILED -> {self.addr}] {e}")
            self.alive = False


class VirtualDevice:
    def __init__(self, listeners, next_session_id_start=1):
        """listeners: list of (label, ip, port) this fake device answers on."""
        self.listeners = listeners
        self.clients = []              # list[ClientConn]
        self.clients_lock = threading.Lock()
        self._session_counter = next_session_id_start
        self._server_sockets = []

    def _next_session_id(self):
        self._session_counter += 1
        return self._session_counter

    def start(self):
        for label, ip, port in self.listeners:
            t = threading.Thread(target=self._listen, args=(label, ip, port), daemon=True)
            t.start()

    def _listen(self, label, ip, port):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((ip, port))
        except OSError as e:
            log(f"!! could not bind {ip}:{port} ({label}): {e}")
            log(f"   (if this is a real device IP, run setup_virtual_lan.sh up first, "
                f"and run this script with sudo)")
            return
        srv.listen(4)
        self._server_sockets.append(srv)
        log(f"listening on {ip}:{port}  (role: {label})")
        while True:
            try:
                sock, addr = srv.accept()
            except OSError:
                return
            log(f"connection from {addr[0]}:{addr[1]} -> {ip}:{port} ({label})")
            conn = ClientConn(sock, addr, label)
            with self.clients_lock:
                self.clients.append(conn)
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: ClientConn):
        buf = b""
        try:
            while True:
                chunk = conn.sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
                frames, buf = split_zk_frames(buf)
                for kind, fdata in frames:
                    if kind != "ZK":
                        continue
                    self._handle_frame(conn, fdata)
        except (ConnectionResetError, OSError):
            pass
        finally:
            conn.alive = False
            with self.clients_lock:
                if conn in self.clients:
                    self.clients.remove(conn)
            log(f"disconnected {conn.addr[0]}:{conn.addr[1]} ({conn.label})")

    def _handle_frame(self, conn: ClientConn, fdata):
        hdr = decode_zk_header(fdata)
        if not hdr:
            return
        cmd, sess, reply, data = hdr["command"], hdr["session_id"], hdr["reply_id"], hdr["data"]
        log(f"[RECV <- {conn.addr[0]}:{conn.addr[1]} ({conn.label})] "
            f"cmd={cmd} ({cmd_name(cmd)}) session={sess} reply={reply} "
            f"datalen={len(data)} data={data[:32].hex()}")

        # very small "act like a real terminal" state machine
        if cmd == 1000:  # CMD_CONNECT
            conn.session_id = self._next_session_id()
            conn.send_frame(2000, reply)  # ACK_OK, no auth required by default
        elif cmd == 1102:  # CMD_AUTH
            conn.send_frame(2000, reply)
        elif cmd in (2000, 2001, 2005):  # client is ACKing something we sent -- no reply needed
            pass
        else:
            # generic "yes, OK" for everything else (OPTIONS, GET_VERSION,
            # REG_EVENT subscribe, ENABLE/DISABLE DEVICE, CLEAR_LCD, etc.)
            conn.send_frame(2000, reply)

    # ---- controller-facing API -------------------------------------------------

    def clients_for(self, label_or_ip):
        with self.clients_lock:
            return [c for c in self.clients
                    if c.label == label_or_ip or c.addr[0] == label_or_ip or True is False]

    def find_targets(self, target):
        """target: a listener label (e.g. 'enter'/'exit') matching how the
        listener that accepted the connection was labeled."""
        with self.clients_lock:
            return [c for c in self.clients if c.label == target]

    def push_event(self, target_label, user_id, punch, verify=1, dt=None):
        dt = dt or datetime.datetime.now()
        payload = build_reg_event_payload(user_id, verify, punch, dt)
        targets = self.find_targets(target_label)
        if not targets:
            log(f"!! no connected client with role '{target_label}' -- "
                f"is your software connected to that IP/port?")
            return False
        for conn in targets:
            conn.send_frame(500, 0, payload)
            log(f"    -> pushed EVENT user_id={user_id!r} "
                f"verify={verify} ({VERIFY_METHODS.get(verify, '?')}) "
                f"punch={punch} ({PUNCH_STATES.get(punch, '?')}) time={dt}")
        return True

    def list_clients(self):
        with self.clients_lock:
            if not self.clients:
                print("  (no clients connected)")
                return
            for c in self.clients:
                print(f"  {c.addr[0]}:{c.addr[1]}  role={c.label}  session_id={c.session_id}")


# --------------------------------------------------------------------------
# interactive controller
# --------------------------------------------------------------------------

HELP_TEXT = """
Commands:
  send enter <user_id> [verify=N]              push a check-in event on the 'enter' listener
  send exit  <user_id> [verify=N]               push a check-out event on the 'exit' listener
  send event <user_id> punch=N [verify=N] [role=enter|exit]
                                                 push a fully custom event
  clients                                       list currently connected clients
  help                                           show this text
  quit / exit                                    shut down the virtual device
"""


def parse_kv_args(tokens):
    kv = {}
    for t in tokens:
        if "=" in t:
            k, v = t.split("=", 1)
            kv[k] = v
    return kv


def controller_loop(device: VirtualDevice):
    print(HELP_TEXT)
    while True:
        try:
            line = input("zk> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        parts = line.split()
        cmd = parts[0].lower()

        if cmd in ("quit", "exit"):
            break
        elif cmd == "help":
            print(HELP_TEXT)
        elif cmd == "clients":
            device.list_clients()
        elif cmd == "send" and len(parts) >= 3:
            sub = parts[1].lower()
            if sub in ("enter", "exit"):
                user_id = parts[2]
                kv = parse_kv_args(parts[3:])
                verify = int(kv.get("verify", 1))
                punch = 0 if sub == "enter" else 1
                device.push_event(sub, user_id, punch, verify=verify)
            elif sub == "event":
                if len(parts) < 4:
                    print("usage: send event <user_id> punch=N [verify=N] [role=enter|exit]")
                    continue
                user_id = parts[2]
                kv = parse_kv_args(parts[3:])
                if "punch" not in kv:
                    print("missing punch=N")
                    continue
                punch = int(kv["punch"])
                verify = int(kv.get("verify", 1))
                role = kv.get("role", "enter")
                device.push_event(role, user_id, punch, verify=verify)
            else:
                print(f"unknown send target: {sub!r}  (expected enter/exit/event)")
        else:
            print(f"unrecognized command: {line!r}   (type 'help')")

    print("shutting down.")


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                  formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--enter-ip", default="192.168.1.201")
    ap.add_argument("--exit-ip", default="192.168.1.202")
    ap.add_argument("--enter-port", type=int, default=4370)
    ap.add_argument("--exit-port", type=int, default=4370)
    ap.add_argument("--same-listener", action="store_true",
                     help="only start ONE listener (on --enter-ip/--enter-port) and treat "
                          "every connection to it as role 'enter'; useful if you only need "
                          "a single fake device")
    args = ap.parse_args()

    if args.same_listener:
        listeners = [("enter", args.enter_ip, args.enter_port)]
    else:
        listeners = [
            ("enter", args.enter_ip, args.enter_port),
            ("exit", args.exit_ip, args.exit_port),
        ]

    device = VirtualDevice(listeners)
    device.start()
    time.sleep(0.3)  # let bind()/listen() log lines print before the prompt appears
    controller_loop(device)


if __name__ == "__main__":
    main()
