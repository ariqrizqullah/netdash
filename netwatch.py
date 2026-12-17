#!/usr/bin/env python3
"""NetWatch: kirim notifikasi Telegram saat ada device baru di jaringan.
Python 3 saja, tanpa paket tambahan. Cocok untuk Termux/Linux/Mac/Windows.

Pakai:
  export TG_TOKEN="token_dari_BotFather"
  export TG_CHAT_ID="chat_id_kamu"
  python netwatch.py

Opsional: SUBNET="192.168.1" (default: terdeteksi otomatis), INTERVAL=60 (detik)
"""
import json
import os
import re
import socket
import subprocess
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

TOKEN = os.environ.get("TG_TOKEN", "")
CHAT_ID = os.environ.get("TG_CHAT_ID", "")
INTERVAL = int(os.environ.get("INTERVAL", "60"))
STATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known_devices.json")

MAC_RE = re.compile(r"([0-9a-f]{2}(?::[0-9a-f]{2}){5})", re.I)


def local_prefix():
    if os.environ.get("SUBNET"):
        return os.environ["SUBNET"].rstrip(".")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0].rsplit(".", 1)[0]
    finally:
        s.close()


def ping(ip):
    try:
        subprocess.run(["ping", "-c", "1", "-W", "1", ip],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
    except Exception:
        pass


def sweep(prefix):
    ips = [f"{prefix}.{i}" for i in range(1, 255)]
    with ThreadPoolExecutor(max_workers=64) as ex:
        list(ex.map(ping, ips))


def read_neighbors(prefix):
    out = ""
    try:
        out += subprocess.run(["ip", "neigh"], capture_output=True,
                              text=True, timeout=5).stdout
    except Exception:
        pass
    try:
        with open("/proc/net/arp") as f:
            out += "\n" + f.read()
    except Exception:
        pass
    found = {}
    for line in out.splitlines():
        ip = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)", line)
        mac = MAC_RE.search(line)
        if not ip or not mac or "FAILED" in line:
            continue
        m = mac.group(1).lower()
        if m == "00:00:00:00:00:00" or not ip.group(1).startswith(prefix + "."):
            continue
        found[m] = ip.group(1)
    return found


def hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "-"


def vendor(mac):
    # Bit kedua byte pertama = 1 berarti MAC acak (Private Wi-Fi Address)
    if int(mac[:2], 16) & 2:
        return "MAC acak (Private Wi-Fi Address)"
    try:
        req = urllib.request.Request("https://api.macvendors.com/" + mac,
                                     headers={"User-Agent": "netwatch"})
        v = urllib.request.urlopen(req, timeout=5).read().decode()[:60]
        time.sleep(1.1)  # batas API gratis: 1 request/detik
        return v
    except Exception:
        return "Tidak diketahui"


def tg(text):
    data = urllib.parse.urlencode({"chat_id": CHAT_ID, "text": text}).encode()
    urllib.request.urlopen(
        f"https://api.telegram.org/bot{TOKEN}/sendMessage", data, timeout=15)


def load():
    try:
        with open(STATE) as f:
            return json.load(f)
    except Exception:
        return None


def save(known):
    with open(STATE, "w") as f:
        json.dump(known, f, indent=2)


def main():
    if not TOKEN or not CHAT_ID:
        raise SystemExit("Isi TG_TOKEN dan TG_CHAT_ID dulu.")
    prefix = local_prefix()
    print(f"Memantau {prefix}.0/24 tiap {INTERVAL} detik. Ctrl+C untuk berhenti.")
    known = load()
    first_run = known is None
    known = known or {}

    while True:
        sweep(prefix)
        now = read_neighbors(prefix)
        if first_run and not now:
            print("Tabel ARP kosong. Android mungkin memblokir akses; coba di PC/Raspberry Pi.")
        new = {m: ip for m, ip in now.items() if m not in known}

        if first_run and now:
            for m, ip in now.items():
                known[m] = {"ip": ip, "first_seen": datetime.now().isoformat()}
            save(known)
            tg(f"✅ NetWatch aktif. {len(now)} device tercatat sebagai baseline.")
            first_run = False
        else:
            for m, ip in new.items():
                info = {"ip": ip, "host": hostname(ip), "vendor": vendor(m),
                        "first_seen": datetime.now().isoformat()}
                known[m] = info
                tg("🆕 Device baru terhubung\n"
                   f"IP: {ip}\n"
                   f"Nama: {info['host']}\n"
                   f"Vendor/Tipe: {info['vendor']}\n"
                   f"MAC: {m.upper()}\n"
                   f"Waktu: {datetime.now():%d-%m-%Y %H:%M:%S}")
            if new:
                save(known)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
