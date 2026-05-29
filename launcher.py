import sys, os, time, webbrowser, threading, ctypes, atexit

# ── Deteksi BASE_DIR ──────────────────────────────────────────
if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

os.chdir(BASE_DIR)
sys.path.insert(0, BASE_DIR)

# ── Konfigurasi ───────────────────────────────────────────────
HOSTNAME    = 'idsnetwork.lan'                          # ← ganti di sini kalau mau nama lain
PORT        = 8080                                         # ← port 80 = tanpa angka di URL
HOSTS_FILE  = r'C:\Windows\System32\drivers\etc\hosts'
HOSTS_ENTRY = f'127.0.0.1\t{HOSTNAME}\t# IDSNETWORK_AUTO'

# ── Cek & minta hak Administrator ────────────────────────────
def is_admin():
    try:    return ctypes.windll.shell32.IsUserAnAdmin()
    except: return False

def request_admin():
    if not is_admin():
        print('[IDSNETWORK] Meminta hak Administrator...')
        ctypes.windll.shell32.ShellExecuteW(
            None, 'runas', sys.executable,
            ' '.join(f'"{a}"' for a in sys.argv),
            None, 1
        )
        sys.exit(0)

# ── Hosts file: tambah entry ──────────────────────────────────
def add_hosts_entry():
    try:
        with open(HOSTS_FILE, 'r') as f:
            content = f.read()
        if HOSTNAME in content:
            print(f'[IDSNETWORK] {HOSTNAME} sudah ada di hosts file ✅')
            return
        with open(HOSTS_FILE, 'a') as f:
            f.write(f'\n{HOSTS_ENTRY}\n')
        print(f'[IDSNETWORK] Berhasil menambahkan {HOSTNAME} ke hosts file ✅')
    except PermissionError:
        print('[IDSNETWORK] ⚠ Gagal edit hosts file — jalankan sebagai Administrator')
    except Exception as e:
        print(f'[IDSNETWORK] ⚠ Hosts file error: {e}')

# ── Hosts file: hapus entry saat keluar ──────────────────────
def remove_hosts_entry():
    try:
        with open(HOSTS_FILE, 'r') as f:
            lines = f.readlines()
        cleaned = [l for l in lines
                   if HOSTNAME not in l and 'IDSNETWORK_AUTO' not in l]
        with open(HOSTS_FILE, 'w') as f:
            f.writelines(cleaned)
        print('[IDSNETWORK] Hosts file dibersihkan ✅')
    except Exception:
        pass

# ── Buka browser setelah Flask siap ──────────────────────────
def buka_browser():
    time.sleep(2)
    url = f'http://{HOSTNAME}' if PORT == 80 else f'http://{HOSTNAME}:{PORT}'
    webbrowser.open(url)

# ── Jalankan Flask ────────────────────────────────────────────
def mulai():
    atexit.register(remove_hosts_entry)

    add_hosts_entry()

    threading.Thread(target=buka_browser, daemon=True).start()

    try:
        from app import app as flask_app
        flask_app.run(
            host='127.0.0.1',
            port=PORT,
            debug=False,
            use_reloader=False,
            threaded=True,
        )
    except OSError as e:
        if '10013' in str(e) or 'Permission' in str(e):
            print(f'\n❌ ERROR: Port {PORT} membutuhkan hak Administrator.')
            print('   Klik kanan IDSNETWORK.exe → Run as Administrator')
        else:
            print(f'\n❌ ERROR: {e}')
        print('\nTekan Enter untuk keluar...')
        input()
    except Exception as e:
        print(f'\n❌ ERROR: {e}')
        print('\nTekan Enter untuk keluar...')
        input()

# ── Entry point ───────────────────────────────────────────────
if __name__ == '__main__':
    request_admin()

    print('=' * 50)
    print('  IDSNETWORK - Network Intrusion Detection')
    url = f'http://{HOSTNAME}' if PORT == 80 else f'http://{HOSTNAME}:{PORT}'
    print(f'  Membuka : {url}')
    print('  Tutup window ini untuk stop server')
    print('=' * 50)

    mulai()