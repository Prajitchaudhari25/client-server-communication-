#!/usr/bin/env python3
import socket, struct, threading, time
import tkinter as tk
from tkinter import scrolledtext
from datetime import datetime

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Protocol constants
CTRL_NORMAL    = 0x01  # encrypted payload OR 'PUB'+pubkey during handshake
CTRL_REKEY_REQ = 0x02
CTRL_REKEY_OK  = 0x03
CTRL_TERMINATE = 0x04

REKEY_THRESHOLD = 2
FRAME_HDR_LEN = 5

def nowts(): return datetime.now().strftime("%H:%M:%S")

def send_all(sock, data: bytes):
    view = memoryview(data)
    while view:
        sent = sock.send(view)
        view = view[sent:]

def recv_exact(sock, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise ConnectionError("Peer closed")
        out.extend(chunk)
    return bytes(out)

def send_frame(sock, ctrl_type: int, payload: bytes):
    hdr = struct.pack("!I B", len(payload)+1, ctrl_type)
    send_all(sock, hdr + payload)

def recv_frame(sock):
    header = recv_exact(sock, FRAME_HDR_LEN)
    (length, ctrl) = struct.unpack("!I B", header)
    payload = recv_exact(sock, length-1)
    return ctrl, payload

def hkdf_derive(shared: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(shared)

def derive_directional_keys(shared: bytes, is_client: bool):
    root = hkdf_derive(shared, b"root")
    k_up = hkdf_derive(root, b"client_to_server")
    k_down = hkdf_derive(root, b"server_to_client")
    return (k_down, k_up) if not is_client else (k_up, k_down)

def int_to_nonce(i: int) -> bytes:
    return i.to_bytes(12, "big")

class AeadChannel:
    def __init__(self, send_key: bytes, recv_key: bytes):
        self._send = AESGCM(send_key)
        self._recv = AESGCM(recv_key)
        self._ctr = 0
        self._seen = set()
    def encrypt(self, pt: bytes):
        nonce = int_to_nonce(self._ctr); self._ctr += 1
        return nonce, self._send.encrypt(nonce, pt, None)
    def decrypt(self, nonce: bytes, ct: bytes):
        if nonce in self._seen:
            raise ValueError("Replay detected")
        self._seen.add(nonce)
        return self._recv.decrypt(nonce, ct, None)

class ServerGUI:
    def __init__(self, host="127.0.0.1", port=5000):
        self.host = host; self.port = port
        self.sock = None; self.conn = None
        self.chan = None
        self.tamper_count = 0
        self.pending_rekey = False
        self.shutdown = False

        self.root = tk.Tk()
        self.root.title("Server (E2EE)")
        self.chat = scrolledtext.ScrolledText(self.root, width=60, height=20, state='disabled')
        self.chat.pack(padx=8, pady=8)
        bottom = tk.Frame(self.root); bottom.pack(fill='x')
        self.entry = tk.Entry(bottom, width=60); self.entry.pack(side='left', padx=8, pady=6)
        self.entry.bind("<Return>", self.send_message)
        tk.Button(bottom, text="Quit", command=self.quit_all).pack(side='right', padx=8)

        threading.Thread(target=self.run_server, daemon=True).start()

    def log(self, s):
        print(f"[SERVER][{nowts()}] {s}")
        self.chat.config(state='normal')
        self.chat.insert(tk.END, f"[{nowts()}] {s}\n")
        self.chat.config(state='disabled')
        self.chat.see(tk.END)

    def quit_all(self):
        self.shutdown = True
        try:
            if self.conn:
                send_frame(self.conn, CTRL_TERMINATE, b''); self.conn.close()
        except Exception: pass
        try:
            if self.sock:
                self.sock.close()
        except Exception: pass
        self.root.destroy()

    def perform_handshake(self):
        priv = x25519.X25519PrivateKey.generate()
        my_pub = priv.public_key().public_bytes_raw()
        self.log("HANDSHAKE: sending PUB and waiting for peer...")
        send_frame(self.conn, CTRL_NORMAL, b'PUB' + my_pub)
        ctrl, payload = recv_frame(self.conn)
        if ctrl != CTRL_NORMAL or not payload.startswith(b'PUB'):
            raise RuntimeError("Handshake failed: expected PUB")
        peer_pub = payload[3:]
        shared = priv.exchange(x25519.X25519PublicKey.from_public_bytes(peer_pub))
        k_send, k_recv = derive_directional_keys(shared, is_client=False)
        self.log("HANDSHAKE: keys derived")
        self.chan = AeadChannel(k_send, k_recv)

    def run_server(self):
        # Create socket in this thread and keep it until quit
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.port)); self.sock.listen(1)
        self.log(f"Listening on {self.host}:{self.port}")
        try:
            self.conn, addr = self.sock.accept()
        except OSError as e:
            self.log(f"Accept error: {e}")
            return
        self.log(f"Connection from {addr}")
        try:
            self.perform_handshake(); self.log("Secure channel established ✓")
        except Exception as e:
            self.log(f"Handshake error: {e}")
            return
        threading.Thread(target=self.recv_loop, daemon=True).start()

    def recv_loop(self):
        try:
            while not self.shutdown:
                ctrl, payload = recv_frame(self.conn)
                if ctrl == CTRL_NORMAL:
                    if len(payload) >= 3 and payload[:3] == b'PUB':
                        self.log("HANDSHAKE: received peer PUB (during rekey)")
                        continue
                    if len(payload) < 12:
                        self.log("Invalid frame"); continue
                    nonce, ct = payload[:12], payload[12:]
                    try:
                        pt = self.chan.decrypt(nonce, ct)
                        self.log(f"[CLIENT] {pt.decode('utf-8','replace')}")
                    except Exception as e:
                        self.tamper_count += 1
                        self.log(f"[auth FAIL] {e} (tamper_count={self.tamper_count})")
                        if self.tamper_count >= REKEY_THRESHOLD:
                            self.log("Tamper threshold reached. Terminating.")
                            send_frame(self.conn, CTRL_TERMINATE, b''); self.conn.close(); break
                        else:
                            self.log("REKEY: sending REKEY_REQ (waiting for REKEY_OK)")
                            send_frame(self.conn, CTRL_REKEY_REQ, b'REKEY?')
                            self.pending_rekey = True
                elif ctrl == CTRL_REKEY_REQ:
                    self.log("REKEY: peer requested -> sending REKEY_OK and performing handshake")
                    send_frame(self.conn, CTRL_REKEY_OK, b'OK')
                    self.perform_handshake(); self.log("REKEY complete ✓"); self.tamper_count = 0; self.pending_rekey = False
                elif ctrl == CTRL_REKEY_OK:
                    if self.pending_rekey:
                        self.log("REKEY: got REKEY_OK -> performing handshake")
                        self.perform_handshake(); self.log("REKEY complete ✓"); self.tamper_count = 0; self.pending_rekey = False
                elif ctrl == CTRL_TERMINATE:
                    self.log("Peer terminated session. Closing."); self.conn.close(); break
        except Exception as e:
            self.log(f"Recv loop ended: {e}")
            try: self.conn.close()
            except: pass

    def send_message(self, event=None):
        msg = self.entry.get().strip()
        if not msg or not self.conn or not self.chan: return
        nonce, ct = self.chan.encrypt(msg.encode('utf-8'))
        send_frame(self.conn, CTRL_NORMAL, nonce + ct)
        self.log(f"[YOU] {msg}")
        self.entry.delete(0, tk.END)

if __name__ == "__main__":
    ServerGUI().root.mainloop()
