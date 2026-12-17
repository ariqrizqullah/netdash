# NetWatch

Pantau device di jaringan rumah: dashboard web, peta jaringan, dan alert Telegram
**detail (IP, tipe perangkat, MAC Address)** saat ada device baru. Python 3 saja,
tanpa pip, aman untuk jaringan pribadi.

## Jalankan

```bash
export TG_TOKEN="token_bot"          # opsional, dari @BotFather
export TG_CHAT_ID="chat_id"          # opsional, dari @userinfobot
export DASH_AUTH="admin:passwordmu"  # sangat disarankan
python netwatch.py
```

Buka `http://127.0.0.1:8080` di HP itu, atau `http://IP-HP:8080` dari perangkat
lain di WiFi yang sama.

Di Termux, agar tetap hidup di latar belakang:

```bash
termux-wake-lock
nohup python netwatch.py > netwatch.log 2>&1 &
```

## Pengaturan (environment variable)

| Nama | Default | Fungsi |
|---|---|---|
| `PORT` | 8080 | Port dashboard |
| `HOST` | 0.0.0.0 | Isi `127.0.0.1` agar hanya bisa dibuka dari perangkat yang sama |
| `INTERVAL` | 60 | Jeda pindai (detik) |
| `SUBNET` | otomatis | Contoh `192.168.1` |
| `DASH_AUTH` | kosong | `user:password` untuk login dashboard |
| `TG_TOKEN` | kosong | Token bot Telegram |
| `TG_CHAT_ID` | kosong | Chat ID tujuan notifikasi |

Ada contoh di `.env.example` — salin ke `.env`, isi nilainya, lalu `export $(cat .env | xargs)`
sebelum menjalankan `netwatch.py` (atau pakai `python-dotenv` kalau mau, tapi ini
sengaja dibuat tanpa dependency tambahan).

## Isi notifikasi Telegram

Setiap device baru terdeteksi akan mengirim pesan lengkap:

```
🆕 Perangkat baru terdeteksi di jaringan!

IP:           192.168.1.42
MAC Address:  AC:87:A3:11:22:33
Tipe/Vendor:  📱 HP/Smartphone (Apple)
Hostname:     iPhone-Budi
Waktu:        2026-12-17 21:05:10
```

Tipe perangkat ditebak dari 3 oktet pertama MAC address (OUI) dengan tabel
vendor bawaan (Apple, Samsung, Xiaomi, Huawei, Oppo, Vivo, router, IoT, dst) —
bukan dengan mengakses perangkat lain, jadi aman dan tidak melanggar privasi
siapa pun selain mendata perangkat yang memang terhubung ke jaringanmu sendiri.

## Unggah ke repo pribadi (GitHub)

```bash
cd netwatch
git init
git add .
git commit -m "NetWatch: dashboard pemantau jaringan rumah"
git branch -M main
git remote add origin git@github.com:USERNAME/netwatch-pribadi.git   # repo PRIVATE
git push -u origin main
```

Pastikan repo-nya **Private** karena `devices.json` (meski masuk `.gitignore`)
berisi riwayat MAC address jaringanmu, dan jangan pernah commit `TG_TOKEN` atau
`DASH_AUTH` langsung ke kode — selalu lewat environment variable / `.env`.

## Catatan

- Run pertama menandai semua device yang ada sebagai "dipercaya" tanpa mengirim spam notifikasi.
- Device baru ditandai "baru" sampai kamu tekan **Percayai** atau **Ubah nama**.
- Android 10+ tanpa root kadang memblokir tabel ARP. Kalau daftar kosong, jalankan di PC atau Raspberry Pi.
- Jangan commit token. `devices.json` berisi daftar MAC dan sudah masuk `.gitignore`.
- Dashboard hanya untuk jaringan WiFi-mu sendiri — jangan expose port ini ke internet publik tanpa HTTPS + auth yang kuat.
