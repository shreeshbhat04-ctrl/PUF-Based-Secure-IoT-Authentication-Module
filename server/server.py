"""
PUF Authentication Server

Supports both TCP socket and UART serial transports.
Handles enrollment and authentication of ESP32-S3 devices
using SRAM PUF-based challenge-response protocol.

Usage:
    TCP mode:   python server.py --transport tcp --port 5555
    UART mode:  python server.py --transport uart --serial-port COM3 --baud 115200
"""

import argparse
import hashlib
import os
import socket
import struct
import sys

from crp_database import CRPDatabase

# Frame constants
FRAME_SOF = 0xAA

# Message types (must match ESP32 protocol.h)
MSG_ENROLL_REQUEST = 0x01
MSG_ENROLL_CHALLENGE = 0x02
MSG_ENROLL_RESPONSE = 0x03
MSG_ENROLL_DONE = 0x04
MSG_AUTH_HELLO = 0x10
MSG_AUTH_CHALLENGE = 0x11
MSG_AUTH_TOKEN = 0x12
MSG_AUTH_RESULT = 0x13
MSG_ERROR = 0xFF

DEVICE_ID_SIZE = 16
CHALLENGE_SIZE = 32
RESPONSE_SIZE = 32
NONCE_SIZE = 16
AUTH_TOKEN_SIZE = 32


class FrameProtocol:
    """Binary frame protocol matching the ESP32 transport layer."""

    def __init__(self, conn):
        """conn: socket object or serial.Serial object."""
        self.conn = conn
        self._is_serial = hasattr(conn, "baudrate")

    def _send_all(self, data):
        if self._is_serial:
            self.conn.write(data)
        else:
            self.conn.sendall(data)

    def _recv_exact(self, n):
        if self._is_serial:
            data = self.conn.read(n)
            if len(data) != n:
                raise ConnectionError(
                    f"Serial read timeout: got {len(data)}/{n} bytes"
                )
            return data
        else:
            buf = b""
            while len(buf) < n:
                chunk = self.conn.recv(n - len(buf))
                if not chunk:
                    raise ConnectionError("TCP connection closed")
                buf += chunk
            return buf

    def _recv_byte(self):
        data = self._recv_exact(1)
        return data[0]

    @staticmethod
    def _compute_checksum(msg_type, length, payload):
        chk = msg_type
        chk ^= length & 0xFF
        chk ^= (length >> 8) & 0xFF
        for b in payload:
            chk ^= b
        return chk & 0xFF

    def send_frame(self, msg_type, payload=b""):
        length = len(payload)
        header = bytes([FRAME_SOF, msg_type]) + struct.pack("<H", length)
        chk = self._compute_checksum(msg_type, length, payload)
        self._send_all(header + payload + bytes([chk]))

    def recv_frame(self):
        # Scan for SOF byte
        while True:
            b = self._recv_byte()
            if b == FRAME_SOF:
                break

        # Read TYPE + LEN (3 bytes)
        hdr = self._recv_exact(3)
        msg_type = hdr[0]
        length = struct.unpack("<H", hdr[1:3])[0]

        # Read payload
        payload = self._recv_exact(length) if length > 0 else b""

        # Read and verify checksum
        chk = self._recv_byte()
        expected = self._compute_checksum(msg_type, length, payload)
        if chk != expected:
            raise ValueError(
                f"Checksum mismatch: received 0x{chk:02x}, "
                f"expected 0x{expected:02x}"
            )

        return msg_type, payload


def handle_enrollment(proto, db):
    """Handle the enrollment protocol from an ESP32 device."""
    msg_type, payload = proto.recv_frame()

    if msg_type != MSG_ENROLL_REQUEST:
        print(f"  [ERROR] Expected ENROLL_REQUEST, got 0x{msg_type:02x}")
        proto.send_frame(MSG_ERROR, bytes([0x01]) + b"Expected ENROLL_REQUEST")
        return

    device_id = payload[:DEVICE_ID_SIZE].hex()
    num_pairs = payload[DEVICE_ID_SIZE]
    print(f"  Device ID: {device_id}")
    print(f"  Requested CRP pairs: {num_pairs}")

    # Clear any existing CRP pairs for re-enrollment
    db.clear_device(device_id)

    for i in range(num_pairs):
        # Generate random challenge
        challenge = os.urandom(CHALLENGE_SIZE)

        # Send challenge to device
        proto.send_frame(
            MSG_ENROLL_CHALLENGE, bytes([i]) + challenge
        )

        # Receive response
        msg_type, payload = proto.recv_frame()
        if msg_type != MSG_ENROLL_RESPONSE:
            print(f"  [ERROR] Expected ENROLL_RESPONSE, got 0x{msg_type:02x}")
            return

        pair_index = payload[0]
        response = payload[1 : 1 + RESPONSE_SIZE]

        # Store CRP pair
        db.store_crp(device_id, challenge.hex(), response.hex())
        print(f"  Stored CRP pair {i + 1}/{num_pairs}")

    # Send enrollment done
    proto.send_frame(MSG_ENROLL_DONE, bytes([0, num_pairs]))
    stats = db.get_stats(device_id)
    print(f"  Enrollment COMPLETE: {stats['total']} pairs stored")


def handle_authentication(proto, db):
    """Handle the authentication protocol from an ESP32 device."""
    msg_type, payload = proto.recv_frame()

    if msg_type != MSG_AUTH_HELLO:
        print(f"  [ERROR] Expected AUTH_HELLO, got 0x{msg_type:02x}")
        proto.send_frame(MSG_ERROR, bytes([0x01]) + b"Expected AUTH_HELLO")
        return

    device_id = payload[:DEVICE_ID_SIZE].hex()
    print(f"  Device ID: {device_id}")

    # Find an unused CRP pair
    crp = db.get_unused_crp(device_id)
    if crp is None:
        print("  [ERROR] No unused CRP pairs available")
        proto.send_frame(
            MSG_ERROR, bytes([0x02]) + b"No CRP pairs available"
        )
        return

    stats = db.get_stats(device_id)
    print(f"  CRP pairs: {stats['available']} available / {stats['total']} total")

    challenge = bytes.fromhex(crp["challenge"])
    stored_response = bytes.fromhex(crp["response"])
    server_nonce = os.urandom(NONCE_SIZE)

    # Send challenge + server_nonce
    proto.send_frame(MSG_AUTH_CHALLENGE, challenge + server_nonce)

    # Receive auth token + device nonce
    msg_type, payload = proto.recv_frame()
    if msg_type != MSG_AUTH_TOKEN:
        print(f"  [ERROR] Expected AUTH_TOKEN, got 0x{msg_type:02x}")
        return

    received_token = payload[:AUTH_TOKEN_SIZE]
    device_nonce = payload[AUTH_TOKEN_SIZE : AUTH_TOKEN_SIZE + NONCE_SIZE]

    # Verify: auth_token = SHA256(stored_response || server_nonce || device_nonce)
    expected_token = hashlib.sha256(
        stored_response + server_nonce + device_nonce
    ).digest()

    if received_token == expected_token:
        # Mark CRP as consumed (prevents replay)
        db.mark_crp_used(device_id, crp["challenge"])

        # Compute server ack for mutual auth
        server_ack = hashlib.sha256(
            received_token + b"SERVER_ACK"
        ).digest()

        proto.send_frame(MSG_AUTH_RESULT, bytes([0]) + server_ack)
        print("  Authentication SUCCESSFUL")
        print(f"  CRP consumed. Remaining: {stats['available'] - 1}")
    else:
        proto.send_frame(MSG_AUTH_RESULT, bytes([1]) + bytes(32))
        print("  Authentication FAILED (token mismatch)")


def handle_connection(proto, db):
    """Dispatch to enrollment or authentication based on first message peek."""
    print("\n--- Waiting for device message ---")

    msg_type, payload = proto.recv_frame()
    print(f"Received message type: 0x{msg_type:02x}")

    if msg_type == MSG_ENROLL_REQUEST:
        print("[ENROLLMENT]")
        device_id = payload[:DEVICE_ID_SIZE].hex()
        num_pairs = payload[DEVICE_ID_SIZE]
        print(f"  Device ID: {device_id}")
        print(f"  Requested CRP pairs: {num_pairs}")

        # Clear existing CRP pairs for re-enrollment
        db.clear_device(device_id)

        for i in range(num_pairs):
            challenge = os.urandom(CHALLENGE_SIZE)
            proto.send_frame(MSG_ENROLL_CHALLENGE, bytes([i]) + challenge)

            resp_type, resp_payload = proto.recv_frame()
            if resp_type != MSG_ENROLL_RESPONSE:
                print(f"  [ERROR] Expected ENROLL_RESPONSE, got 0x{resp_type:02x}")
                return
            response = resp_payload[1 : 1 + RESPONSE_SIZE]
            db.store_crp(device_id, challenge.hex(), response.hex())
            print(f"  Stored CRP pair {i + 1}/{num_pairs}")

        proto.send_frame(MSG_ENROLL_DONE, bytes([0, num_pairs]))
        print(f"  Enrollment COMPLETE")

    elif msg_type == MSG_AUTH_HELLO:
        print("[AUTHENTICATION]")
        device_id = payload[:DEVICE_ID_SIZE].hex()
        print(f"  Device ID: {device_id}")

        crp = db.get_unused_crp(device_id)
        if crp is None:
            print("  [ERROR] No unused CRP pairs available")
            proto.send_frame(MSG_ERROR, bytes([0x02]) + b"No CRP pairs available")
            return

        stats = db.get_stats(device_id)
        print(f"  CRP: {stats['available']} available / {stats['total']} total")

        challenge = bytes.fromhex(crp["challenge"])
        stored_response = bytes.fromhex(crp["response"])
        server_nonce = os.urandom(NONCE_SIZE)

        proto.send_frame(MSG_AUTH_CHALLENGE, challenge + server_nonce)

        tok_type, tok_payload = proto.recv_frame()
        if tok_type != MSG_AUTH_TOKEN:
            print(f"  [ERROR] Expected AUTH_TOKEN, got 0x{tok_type:02x}")
            return

        received_token = tok_payload[:AUTH_TOKEN_SIZE]
        device_nonce = tok_payload[AUTH_TOKEN_SIZE : AUTH_TOKEN_SIZE + NONCE_SIZE]

        expected_token = hashlib.sha256(
            stored_response + server_nonce + device_nonce
        ).digest()

        if received_token == expected_token:
            db.mark_crp_used(device_id, crp["challenge"])
            server_ack = hashlib.sha256(
                received_token + b"SERVER_ACK"
            ).digest()
            proto.send_frame(MSG_AUTH_RESULT, bytes([0]) + server_ack)
            print("  Authentication SUCCESSFUL")
        else:
            proto.send_frame(MSG_AUTH_RESULT, bytes([1]) + bytes(32))
            print("  Authentication FAILED (token mismatch)")

    else:
        print(f"[ERROR] Unknown message type: 0x{msg_type:02x}")
        proto.send_frame(MSG_ERROR, bytes([0xFF]) + b"Unknown message type")


def run_tcp_server(port, db):
    """Run the server in TCP socket mode."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(1)
    print(f"TCP server listening on 0.0.0.0:{port}")
    print("Waiting for ESP32 connections...\n")

    try:
        while True:
            conn, addr = srv.accept()
            print(f"Connection from {addr[0]}:{addr[1]}")
            proto = FrameProtocol(conn)
            try:
                handle_connection(proto, db)
            except Exception as e:
                print(f"  [ERROR] {e}")
            finally:
                conn.close()
                print(f"Connection from {addr[0]}:{addr[1]} closed")
    except KeyboardInterrupt:
        print("\nServer shutting down.")
    finally:
        srv.close()


def run_uart_server(serial_port, baud, db):
    """Run the server in UART serial mode."""
    try:
        import serial
    except ImportError:
        print("ERROR: pyserial not installed. Run: pip install pyserial")
        sys.exit(1)

    ser = serial.Serial(serial_port, baud, timeout=10)
    print(f"UART server on {serial_port} at {baud} baud")
    print("Waiting for ESP32 messages...\n")

    proto = FrameProtocol(ser)
    try:
        while True:
            try:
                handle_connection(proto, db)
            except ConnectionError as e:
                print(f"  [WARN] {e} -- retrying")
            except Exception as e:
                print(f"  [ERROR] {e}")
    except KeyboardInterrupt:
        print("\nServer shutting down.")
    finally:
        ser.close()


def main():
    parser = argparse.ArgumentParser(
        description="PUF Authentication Server for ESP32-S3"
    )
    parser.add_argument(
        "--transport",
        choices=["tcp", "uart"],
        default="tcp",
        help="Communication transport (default: tcp)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=5555,
        help="TCP port to listen on (default: 5555)",
    )
    parser.add_argument(
        "--serial-port",
        default="COM3",
        help="Serial port for UART mode (default: COM3)",
    )
    parser.add_argument(
        "--baud",
        type=int,
        default=115200,
        help="UART baud rate (default: 115200)",
    )
    parser.add_argument(
        "--db",
        default="crp_store.json",
        help="Path to CRP database file (default: crp_store.json)",
    )
    args = parser.parse_args()

    db = CRPDatabase(args.db)
    print(f"CRP database: {args.db}")

    if args.transport == "tcp":
        run_tcp_server(args.port, db)
    else:
        run_uart_server(args.serial_port, args.baud, db)


if __name__ == "__main__":
    main()
