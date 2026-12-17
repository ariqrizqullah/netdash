#!/usr/bin/env python3
"""
NetWatch - pemantau perangkat jaringan rumah (dashboard web + alert Telegram)
Hanya pakai Python standard library, tanpa pip, tanpa internet saat berjalan
(kecuali saat mengirim notifikasi ke Telegram).
"""

import os
import re
import json
import time
import socket
import base64
import threading
import subprocess
import urllib.request
import urllib.parse
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# ---------------------------------------------------------------- konfigurasi
PORT = int(os.environ.get("PORT", 8080))
HOST = os.environ.get("HOST", "0.0.0.0")
INTERVAL = int(os.environ.get("INTERVAL", 60))
SUBNET_CFG = os.environ.get("SUBNET", "").strip()
DASH_AUTH = os.environ.get("DASH_AUTH", "").strip()
TG_TOKEN = os.environ.get("TG_TOKEN", "").strip()
TG_CHAT_ID = os.environ.get("TG_CHAT_ID", "").strip()

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "devices.json"
HTML_PATH = BASE_DIR / "index.html"

LOCK = threading.Lock()
STATE = {
    "devices": {},       # mac -> dict
    "gateway": None,
    "prefix": None,
    "scanned_at": None,
    "scanning": False,
    "first_run_done": False,
}

# -------------------------------------------------------- tabel vendor (OUI)
# Beberapa prefix MAC paling umum, cukup untuk menebak merek / tipe perangkat
# tanpa perlu database IEEE penuh (dan tanpa koneksi internet).
OUI = {
    "F4:5C:89": ("Apple", "phone"), "AC:87:A3": ("Apple", "phone"),
    "3C:15:C2": ("Apple", "phone"), "F0:18:98": ("Apple", "phone"),
    "A4:C3:61": ("Apple", "phone"), "88:66:5A": ("Apple", "phone"),
    "DC:A9:04": ("Apple", "phone"), "28:6A:BA": ("Apple", "phone"),
    "34:36:3B": ("Apple", "phone"), "D0:03:4B": ("Apple", "phone"),
    "E4:98:D6": ("Apple", "phone"), "7C:D1:C3": ("Apple", "phone"),
    "A8:5C:2C": ("Apple", "phone"), "F8:FF:C2": ("Apple", "phone"),
    "9C:35:EB": ("Samsung", "phone"), "5C:0A:5B": ("Samsung", "phone"),
    "8C:79:67": ("Samsung", "phone"), "D0:59:E4": ("Samsung", "phone"),
    "C0:BA:AD": ("Samsung", "phone"), "A0:21:95": ("Samsung", "phone"),
    "E8:50:8B": ("Samsung", "phone"), "34:14:5F": ("Samsung", "phone"),
    "68:1A:B2": ("Samsung", "phone"), "F4:42:8F": ("Samsung", "phone"),
    "44:85:00": ("Xiaomi", "phone"), "28:6C:07": ("Xiaomi", "phone"),
    "64:09:80": ("Xiaomi", "phone"), "78:11:DC": ("Xiaomi", "phone"),
    "F8:A4:5F": ("Xiaomi", "phone"), "AC:C1:EE": ("Xiaomi", "phone"),
    "34:CE:00": ("Xiaomi", "phone"), "F0:B4:29": ("Xiaomi", "phone"),
    "20:A6:83": ("Huawei", "phone"), "00:E0:FC": ("Huawei", "phone"),
    "48:7A:DA": ("Huawei", "phone"), "D4:6E:5C": ("Huawei", "phone"),
    "10:47:80": ("Huawei", "phone"), "F4:40:E3": ("Huawei", "phone"),
    "40:B0:FA": ("Oppo", "phone"), "AC:C8:00": ("Oppo", "phone"),
    "9C:28:EF": ("Oppo", "phone"),
    "D8:5D:4C": ("Vivo", "phone"), "F0:98:9D": ("Vivo", "phone"),
    "A4:50:46": ("OnePlus", "phone"), "94:65:2D": ("OnePlus", "phone"),
    "F4:F5:D8": ("Google", "phone"), "3C:28:6D": ("Google", "phone"),
    "38:8B:59": ("Realme", "phone"),
    "DC:A6:32": ("Raspberry Pi", "iot"), "B8:27:EB": ("Raspberry Pi", "iot"),
    "E4:5F:01": ("Raspberry Pi", "iot"),
    "18:FE:34": ("Espressif (ESP8266/32)", "iot"), "24:0A:C4": ("Espressif", "iot"),
    "30:AE:A4": ("Espressif", "iot"), "AC:67:B2": ("Espressif", "iot"),
    "EC:FA:BC": ("Xiaomi IoT", "iot"), "50:8A:06": ("Xiaomi IoT", "iot"),
    "00:17:88": ("Philips Hue", "iot"),
    "FC:A6:67": ("TP-Link", "router"), "50:C7:BF": ("TP-Link", "router"),
    "14:CC:20": ("TP-Link", "router"), "C4:6E:1F": ("TP-Link", "router"),
    "A0:F3:C1": ("ASUS", "router"), "1C:B7:2C": ("ASUS", "router"),
    "C8:3A:35": ("Huawei (router)", "router"),
    "00:1A:11": ("Google/Nest", "iot"),
    "DC:A6:32:00": ("Raspberry Pi", "iot"),
    "B4:E6:2D": ("TCL/Alcatel", "phone"),
    "70:B3:D5": ("Motorola", "phone"), "24:DA:9B": ("Motorola", "phone"),
    "F4:F1:E1": ("Lenovo/Motorola", "phone"),
    "A4:77:33": ("Dell", "laptop"), "D4:81:D7": ("Dell", "laptop"),
    "F0:1F:AF": ("HP", "laptop"), "3C:52:82": ("HP", "laptop"),
    "00:1E:C2": ("Apple (Mac)", "laptop"),
}


def vendor_lookup(mac: str):
    """Tebak merek & tipe perangkat dari 3 oktet pertama MAC address."""
    prefix = mac.upper()[:8]
    if prefix in OUI:
        return OUI[prefix]
    prefix6 = ":".join(mac.upper().split(":")[:3])
    return OUI.get(prefix6, (None, None))


TYPE_LABEL = {
    "phone": "📱 HP/Smartphone",
    "iot": "🔌 IoT/Smart device",
    "router": "📶 Router/AP",
    "laptop": "💻 Laptop/PC",
}


def guess_type_label(vendor, kind, hostname):
    host = (hostname or "").lower()
    if any(k in host for k in ("iphone", "android", "redmi", "galaxy", "oppo", "vivo", "pixel")):
        kind = kind or "phone"
    if kind:
        return TYPE_LABEL.get(kind, "❔ Tidak diketahui")
    return "❔ Tidak diketahui"


# --------------------------------------------------------------- utilitas IP
def local_ip_and_prefix():
    """Dapatkan IP lokal perangkat ini dan prefix subnet (a.b.c)."""
    if SUBNET_CFG:
        return None, SUBNET_CFG
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip, ".".join(ip.split(".")[:3])
    except Exception:
        return None, "192.168.1"


def guess_gateway(prefix):
    # cek gateway lewat `ip route` kalau tersedia, fallback .1
    try:
        out = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=2).stdout
        m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return f"{prefix}.1"


def ping_sweep(prefix):
    """Ping semua host 1-254 secara paralel supaya masuk ke tabel ARP."""
    def ping(i):
        ip = f"{prefix}.{i}"
        try:
            subprocess.run(
                ["ping", "-c", "1", "-W", "1", ip],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2,
            )
        except Exception:
            pass

    threads = []
    for i in range(1, 255):
        t = threading.Thread(target=ping, args=(i,), daemon=True)
        t.start()
        threads.append(t)
        if len(threads) >= 64:  # batasi thread sekaligus
            for th in threads:
                th.join()
            threads = []
    for th in threads:
        th.join()


def _read_proc_arp():
    """Cara 1: /proc/net/arp (sering diblokir di Android 10+)."""
    rows = []
    with open("/proc/net/arp") as f:
        lines = f.read().splitlines()[1:]
    for line in lines:
        parts = line.split()
        if len(parts) >= 4:
            ip, flags, mac = parts[0], parts[2], parts[3]
            if flags != "0x0" and mac != "00:00:00:00:00:00":
                rows.append((ip, mac.lower()))
    return rows


def _read_ip_neigh():
    """Cara 2: `ip neigh show` (jalan di Termux tanpa root)."""
    out = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, timeout=3).stdout
    rows = []
    for line in out.splitlines():
        # contoh: 192.168.1.10 dev wlan0 lladdr 7e:b1:58:31:48:97 REACHABLE
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s.*?lladdr\s+([0-9a-fA-F:]{17})\s+(\S+)", line)
        if not m:
            continue  # FAILED/INCOMPLETE tidak punya lladdr -> perangkat tidak ada
        ip, mac, state = m.group(1), m.group(2).lower(), m.group(3).upper()
        # STALE = entri lama yang tidak tersentuh ping sweep barusan -> anggap offline
        if state in ("REACHABLE", "DELAY", "PROBE", "PERMANENT"):
            rows.append((ip, mac))
    return rows


def _read_arp_cmd():
    """Cara 3: `arp -a`."""
    out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=3).stdout
    return [(m.group(1), m.group(2).lower())
            for m in re.finditer(r"\(([\d.]+)\) at ([0-9a-fA-F:]{17})", out)]


def read_arp_table():
    """Baca tabel ARP -> list (ip, mac). Coba beberapa cara sampai ada yang berhasil."""
    for reader in (_read_proc_arp, _read_ip_neigh, _read_arp_cmd):
        try:
            rows = reader()
            if rows:
                return rows
        except Exception:
            continue
    return []


def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0].split(".")[0]
    except Exception:
        return "-"


# ---------------------------------------------------------------- Telegram
def send_telegram(text):
    if not TG_TOKEN or not TG_CHAT_ID:
        return
    url = f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage"
    data = urllib.parse.urlencode({
        "chat_id": TG_CHAT_ID,
        "text": text,
        "parse_mode": "Markdown",
        "disable_web_page_preview": "true",
    }).encode()
    try:
        req = urllib.request.Request(url, data=data, method="POST")
        urllib.request.urlopen(req, timeout=8)
    except Exception as e:
        print("Gagal kirim Telegram:", e)


def notify_new_device(d):
    tipe = guess_type_label(d.get("vendor"), d.get("kind"), d.get("host"))
    msg = (
        "🆕 *Perangkat baru terdeteksi di jaringan!*\n\n"
        f"*IP:*  `{d['ip']}`\n"
        f"*MAC Address:*  `{d['mac'].upper()}`\n"
        f"*Tipe/Vendor:*  {tipe} ({d.get('vendor') or 'tidak diketahui'})\n"
        f"*Hostname:*  `{d.get('host') or '-'}`\n"
        f"*Waktu:*  {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n"
        "Buka dashboard untuk menandai _Percayai_ atau mengubah nama."
    )
    send_telegram(msg)


def notify_online(d):
    tipe = guess_type_label(d.get("vendor"), d.get("kind"), d.get("host"))
    msg = (
        "🟢 *Perangkat online*\n\n"
        f"*Nama:*  {d.get('label') or d.get('host') or d.get('vendor') or '-'}\n"
        f"*IP:*  `{d['ip']}`\n"
        f"*MAC Address:*  `{d['mac'].upper()}`\n"
        f"*Tipe/Vendor:*  {tipe} ({d.get('vendor') or 'tidak diketahui'})\n"
        f"*Waktu:*  {time.strftime('%Y-%m-%d %H:%M:%S')}"
    )
    send_telegram(msg)


# ------------------------------------------------------------- persistensi
def load_db():
    if DB_PATH.exists():
        try:
            return json.loads(DB_PATH.read_text())
        except Exception:
            return {}
    return {}


def save_db():
    with LOCK:
        out = {mac: {k: v for k, v in d.items() if k != "online"} for mac, d in STATE["devices"].items()}
    tmp = DB_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(out, indent=2, ensure_ascii=False))
    tmp.replace(DB_PATH)


# ------------------------------------------------------------------- scan
def do_scan():
    with LOCK:
        STATE["scanning"] = True
    try:
        _, prefix = local_ip_and_prefix()
        gateway = guess_gateway(prefix)
        ping_sweep(prefix)
        arp = read_arp_table()

        seen_macs = set()
        new_devices = []
        came_online = []

        with LOCK:
            devices = STATE["devices"]
            for ip, mac in arp:
                if not ip.startswith(prefix + "."):
                    continue
                seen_macs.add(mac)
                was = devices.get(mac)
                vendor, kind = vendor_lookup(mac)
                host = reverse_dns(ip)
                now = time.strftime("%Y-%m-%dT%H:%M:%S")

                if was is None:
                    d = {
                        "mac": mac, "ip": ip, "vendor": vendor, "kind": kind,
                        "host": host, "label": "", "trusted": not STATE["first_run_done"],
                        "online": True, "first_seen": now, "last_seen": now,
                    }
                    devices[mac] = d
                    if STATE["first_run_done"]:
                        new_devices.append(dict(d))
                else:
                    was.update({"ip": ip, "online": True, "last_seen": now})
                    if host != "-":
                        was["host"] = host
                    if was.get("_was_offline"):
                        came_online.append(dict(was))
                    was.pop("_was_offline", None)

            for mac, d in devices.items():
                if mac not in seen_macs:
                    if d.get("online"):
                        d["_was_offline"] = True
                    d["online"] = False

            STATE["gateway"] = gateway
            STATE["prefix"] = prefix
            STATE["scanned_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            STATE["first_run_done"] = True
            STATE["scanning"] = False

        for d in new_devices:
            notify_new_device(d)
        save_db()
    except Exception as e:
        print("Scan error:", e)
        with LOCK:
            STATE["scanning"] = False


def scan_loop():
    while True:
        do_scan()
        time.sleep(INTERVAL)


# --------------------------------------------------------------- HTTP API
class Handler(BaseHTTPRequestHandler):
    server_version = "NetWatch/1.0"

    def log_message(self, fmt, *args):
        pass

    def _auth_ok(self):
        if not DASH_AUTH:
            return True
        hdr = self.headers.get("Authorization", "")
        if not hdr.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(hdr[6:]).decode()
        except Exception:
            return False
        return decoded == DASH_AUTH

    def _need_auth(self):
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="NetWatch"')
        self.end_headers()

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._auth_ok():
            return self._need_auth()
        if self.path in ("/", "/index.html"):
            try:
                body = HTML_PATH.read_bytes()
            except FileNotFoundError:
                return self._json({"error": "index.html tidak ditemukan"}, 404)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/devices"):
            with LOCK:
                devs = []
                for d in STATE["devices"].values():
                    dd = dict(d)
                    dd.pop("_was_offline", None)
                    dd["type_label"] = guess_type_label(dd.get("vendor"), dd.get("kind"), dd.get("host"))
                    devs.append(dd)
                self._json({
                    "devices": devs,
                    "gateway": STATE["gateway"],
                    "prefix": STATE["prefix"],
                    "scanned_at": STATE["scanned_at"],
                    "scanning": STATE["scanning"],
                })
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        if not self._auth_ok():
            return self._need_auth()
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except Exception:
            body = {}

        if self.path.startswith("/api/scan"):
            threading.Thread(target=do_scan, daemon=True).start()
            self._json({"ok": True})
        elif self.path.startswith("/api/device"):
            mac = (body.get("mac") or "").lower()
            with LOCK:
                d = STATE["devices"].get(mac)
                if not d:
                    return self._json({"error": "device tidak ditemukan"}, 404)
                if "label" in body:
                    d["label"] = body["label"]
                if "trusted" in body:
                    d["trusted"] = bool(body["trusted"])
            save_db()
            self._json({"ok": True})
        else:
            self._json({"error": "not found"}, 404)


def main():
    raw = load_db()
    with LOCK:
        STATE["devices"] = raw
        STATE["first_run_done"] = bool(raw)  # kalau sudah ada data lama, jangan anggap "run pertama"

    threading.Thread(target=scan_loop, daemon=True).start()

    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"NetWatch jalan di http://{HOST}:{PORT}  (tekan Ctrl+C untuk stop)")
    if not DASH_AUTH:
        print("PERINGATAN: DASH_AUTH belum diset, dashboard bisa dibuka siapa saja di jaringan ini.")
    if not TG_TOKEN or not TG_CHAT_ID:
        print("Info: TG_TOKEN/TG_CHAT_ID belum diset, notifikasi Telegram nonaktif.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nBerhenti.")


if __name__ == "__main__":
    main()
