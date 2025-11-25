#!/usr/bin/env python3
"""
proxy_gui.py - Minimal GUI Proxy with tamper toggle, direction dropdown, and pause seconds.
Shows a tiny window; detailed logs still to console.
"""
import socket, struct, threading, time
import tkinter as tk
from tkinter import ttk, scrolledtext
from datetime import datetime

# Protocol constants
CTRL_NORMAL    = 0x01  # encrypted payload OR 'PUB'+pubkey during handshake
CTRL_REKEY_REQ = 0x02
CTRL_REKEY_OK  = 0x03
CTRL_TERMINATE = 0x04

REKEY_THRESHOLD = 2
PAUSE_DEFAULT = 3.0
FRAME_HDR_LEN = 5

def nowts(): return datetime.now().strftime("%H:%M:%S")

def recv_exact(sock, n):
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise ConnectionError("peer closed")
        out.extend(chunk)
    return bytes(out)

def recv_frame(sock):
    header = recv_exact(sock, FRAME_HDR_LEN)
    (length, ctrl) = struct.unpack("!I B", header)
    payload = recv_exact(sock, length-1)
    return ctrl, payload

def send_all(sock, data):
    view = memoryview(data)
    while view:
        sent = sock.send(view)
        view = view[sent:]

def send_frame(sock, ctrl, payload):
    hdr = struct.pack("!I B", len(payload)+1, ctrl)
    send_all(sock, hdr + payload)

class ProxyGUI:
    def __init__(self, listen_host="127.0.0.1", listen_port=4000, remote_host="127.0.0.1", remote_port=5000):
        # Create root FIRST, then Variables (fixes "Too early to create variable")
        self.root = tk.Tk()
        self.root.title("Proxy (MITM/Tamper)")

        # Networking
        self.listen_host = listen_host; self.listen_port = listen_port
        self.remote_host = remote_host; self.remote_port = remote_port
        self.srv = None; self.conn = None; self.remote = None

        # UI variables
        self.tamper = tk.BooleanVar(value=False)
        self.direction = tk.StringVar(value="c2s")
        self.pause_seconds = tk.DoubleVar(value=PAUSE_DEFAULT)
        self.tamper_paused_until = 0.0
        self.c2s = 0; self.s2c = 0

        top = tk.Frame(self.root); top.pack(fill='x', padx=8, pady=6)
        ttk.Label(top, text=f"Listen {listen_host}:{listen_port}  →  Remote {remote_host}:{remote_port}").pack(side='left')
        controls = tk.Frame(self.root); controls.pack(fill='x', padx=8, pady=4)
        ttk.Checkbutton(controls, text="Incursion ON", variable=self.tamper).pack(side='left', padx=6)
        ttk.Label(controls, text="Direction").pack(side='left', padx=6)
        dir_box = ttk.Combobox(controls, width=6, textvariable=self.direction, values=["c2s","s2c"], state='readonly'); dir_box.pack(side='left')
        ttk.Label(controls, text="Pause (s)").pack(side='left', padx=6)
        pause_entry = ttk.Entry(controls, width=6, textvariable=self.pause_seconds); pause_entry.pack(side='left')
        quit_btn = ttk.Button(controls, text="Quit", command=self.quit_all); quit_btn.pack(side='right')

        self.logbox = scrolledtext.ScrolledText(self.root, width=70, height=20, state='disabled')
        self.logbox.pack(padx=8, pady=8)

        threading.Thread(target=self.start_proxy, daemon=True).start()

    def log(self, s):
        print(f"[PROXY][{nowts()}] {s}")
        self.logbox.config(state='normal')
        self.logbox.insert(tk.END, f"[{nowts()}] {s}\n")
        self.logbox.config(state='disabled')
        self.logbox.see(tk.END)

    def quit_all(self):
        try:
            if self.conn: self.conn.close()
        except Exception: pass
        try:
            if self.remote: self.remote.close()
        except Exception: pass
        try:
            if self.srv: self.srv.close()
        except Exception: pass
        self.root.destroy()

    def start_proxy(self):
        try:
            self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.srv.bind((self.listen_host, self.listen_port)); self.srv.listen(1)
            self.log(f"listening on {self.listen_host}:{self.listen_port}, forwarding to {self.remote_host}:{self.remote_port}")
            self.conn, addr = self.srv.accept()
            self.log(f"client connected from {addr}")
            self.remote = socket.create_connection((self.remote_host, self.remote_port))
            self.log("connected to remote server")
            threading.Thread(target=self._forward_loop, args=(self.conn, self.remote, "c2s"), daemon=True).start()
            threading.Thread(target=self._forward_loop, args=(self.remote, self.conn, "s2c"), daemon=True).start()
        except Exception as e:
            self.log(f"proxy error: {e}")

    def _forward_loop(self, src, dst, tag):
        try:
            while True:
                ctrl, payload = recv_frame(src)
                if tag == "c2s": self.c2s += 1
                else: self.s2c += 1
                is_pub_handshake = (len(payload) >= 3 and payload[:3] == b'PUB')
                if ctrl in (CTRL_REKEY_REQ, CTRL_REKEY_OK):
                    self.tamper_paused_until = time.time() + float(self.pause_seconds.get())
                    self.log(f"observed {'REKEY_REQ' if ctrl==CTRL_REKEY_REQ else 'REKEY_OK'} - pausing tamper for {self.pause_seconds.get():.1f}s")
                if is_pub_handshake:
                    self.log(f"forwarding handshake PUB frame ({tag}) - not tampering")
                tamper_allowed = self.tamper.get() and (time.time() >= self.tamper_paused_until)
                if tamper_allowed and ctrl == CTRL_NORMAL and not is_pub_handshake and (
                    (self.direction.get() == "c2s" and tag == "c2s") or (self.direction.get() == "s2c" and tag == "s2c")
                ):
                    if len(payload) > 0:
                        payload = payload[:-1] + bytes([payload[-1] ^ 0x01])
                        self.log(f"tampered {tag} frame (count {self.c2s if tag=='c2s' else self.s2c})")
                send_frame(dst, ctrl, payload)
        except Exception as e:
            self.log(f"forward loop {tag} ended: {e}")

if __name__ == "__main__":
    ProxyGUI().root.mainloop()
