"""
packet_detector.py — Real-time network monitor
Mode 1: Scapy  (packet-level, agregasi per 1 detik) — butuh Npcap + admin
Mode 2: psutil (statistics-level, fallback otomatis)

Alur Scapy:
  Thread 1: sniff() → simpan paket ke _pkt_buffer
  Thread 2: setiap 1 detik → ambil buffer → hitung fitur agregat → prediksi 1x
"""
import sys, os

if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

import time
import threading
import numpy as np
import pandas as pd
import joblib
from datetime import datetime
from collections import defaultdict

# ── Coba import Scapy ─────────────────────────────────────────
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, conf
    conf.verb = 0
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False

# ── Nama fitur (sesuai urutan training) ───────────────────────
FEATURE_NAMES = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
    'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
    'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
    'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login',
    'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
    'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
    'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
    'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate',
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate',
]

# ── Peta port → nama service NSL-KDD ─────────────────────────
PORT_SERVICE = {
    80: 'http', 443: 'http', 8080: 'http', 8443: 'http',
    21: 'ftp',  20: 'ftp_data',
    25: 'smtp', 587: 'smtp', 465: 'smtp',
    22: 'ssh',  53: 'domain_u',
    110: 'pop_3', 995: 'pop_3',
    143: 'imap4', 993: 'imap4',
    23: 'telnet',
}

# ── Load model ────────────────────────────────────────────────
MODEL_DIR = os.path.join(BASE_DIR, 'model')

model    = joblib.load(os.path.join(MODEL_DIR, 'rf_model.pkl'))
scaler   = joblib.load(os.path.join(MODEL_DIR, 'scaler.pkl'))
encoders = joblib.load(os.path.join(MODEL_DIR, 'encoders.pkl'))

try:
    label_encoder_y = joblib.load(os.path.join(MODEL_DIR, 'label_encoder_y.pkl'))
    USE_LE = True
except FileNotFoundError:
    label_encoder_y = None
    USE_LE = False

# ── State global ──────────────────────────────────────────────
results_log  = []
is_capturing = False
monitor_mode = 'psutil'
prev_stats   = None

# Buffer paket Scapy — dikumpul per 1 detik
_pkt_buffer = []
_pkt_lock   = threading.Lock()

ICON_MAP = {'Normal': '✅', 'DoS': '🚨', 'Probe': '⚠️', 'U2R': '💀'}


# ── Helpers ───────────────────────────────────────────────────
def encode_safe(encoder, val, default=0):
    try:    return int(encoder.transform([val])[0])
    except: return default

def decode_pred(raw):
    if USE_LE and label_encoder_y is not None:
        try:    return str(label_encoder_y.inverse_transform([int(raw)])[0])
        except: pass
    return str(raw)

def predict_features(features_list):
    df     = pd.DataFrame([features_list], columns=FEATURE_NAMES)
    scaled = scaler.transform(df)
    raw    = model.predict(scaled)[0]
    proba  = model.predict_proba(scaled)[0]
    return decode_pred(raw), round(float(np.max(proba)) * 100, 1)

def save_result(prediction, conf, proto, service, flag,
                src_ip, dst_ip, dport,
                bytes_sent, bytes_recv,
                pkts_sent, pkts_recv, errors, mode):
    ts = datetime.now().strftime('%H:%M:%S')
    result = {
        'time':       ts,
        'prediction': prediction,
        'confidence': conf,
        'proto':      proto,
        'service':    service,
        'flag':       flag,
        'src_ip':     src_ip,
        'dst_ip':     dst_ip,
        'dport':      dport,
        'icon':       ICON_MAP.get(prediction, '❓'),
        'bytes_sent': f'{bytes_sent:,}',
        'bytes_recv': f'{bytes_recv:,}',
        'pkts_sent':  int(pkts_sent),
        'pkts_recv':  int(pkts_recv),
        'errors':     int(errors),
        'mode':       mode,
    }
    results_log.append(result)
    if len(results_log) > 100:
        results_log.pop(0)
    if prediction != 'Normal':
        print(f"[{ts}] {ICON_MAP.get(prediction,'❓')} {prediction} ({conf}%) "
              f"[{mode}] {proto}/{flag} ↑{bytes_sent} ↓{bytes_recv}")


# ══════════════════════════════════════════════════════════════
# MODE SCAPY
# ══════════════════════════════════════════════════════════════

def map_tcp_flags(flags_int):
    SYN = 0x02; ACK = 0x10; FIN = 0x01; RST = 0x04
    if   flags_int & RST:
        return 'REJ' if not (flags_int & ACK) else 'RSTO'
    elif (flags_int & SYN) and not (flags_int & ACK): return 'S0'
    elif (flags_int & SYN) and (flags_int & ACK):     return 'S1'
    elif (flags_int & FIN) and (flags_int & ACK):     return 'SF'
    return 'OTH'

def _scapy_callback(pkt):
    """Hanya kumpulkan paket ke buffer — TIDAK prediksi di sini."""
    if not is_capturing:    return
    if not pkt.haslayer(IP): return
    with _pkt_lock:
        _pkt_buffer.append(pkt)

def _aggregate_and_predict():
    """
    Berjalan di thread terpisah.
    Setiap 1 detik: ambil semua paket → hitung fitur agregat → 1x prediksi.
    """
    while is_capturing:
        time.sleep(1)

        with _pkt_lock:
            batch = list(_pkt_buffer)
            _pkt_buffer.clear()

        if not batch:
            continue

        # ── Agregasi semua paket dalam 1 detik ───────────────
        total_bytes_sent = 0
        total_bytes_recv = 0
        pkts_sent        = 0
        syn_count        = 0
        rej_count        = 0
        wrong_frag       = 0
        urgent_count     = 0
        land_count       = 0

        proto_votes   = defaultdict(int)
        service_votes = defaultdict(int)
        flag_votes    = defaultdict(int)
        dst_ips       = set()
        src_ips       = set()

        for pkt in batch:
            try:
                ip      = pkt[IP]
                pkt_len = len(pkt)

                dst_ips.add(ip.dst)
                src_ips.add(ip.src)
                total_bytes_sent += pkt_len
                pkts_sent        += 1

                proto_str = {6: 'tcp', 17: 'udp', 1: 'icmp'}.get(ip.proto, 'tcp')
                proto_votes[proto_str] += 1

                flag_str = 'OTH'
                dport    = 0

                if pkt.haslayer(TCP):
                    tcp            = pkt[TCP]
                    dport          = tcp.dport
                    flag_str       = map_tcp_flags(int(tcp.flags))
                    if flag_str == 'S0':            syn_count += 1
                    if flag_str in ('REJ', 'RSTO'): rej_count += 1
                    if tcp.urgptr > 0:              urgent_count += 1
                elif pkt.haslayer(UDP):
                    dport    = pkt[UDP].dport
                    flag_str = 'SF'   # UDP normal → SF, cegah false DoS

                service_str = PORT_SERVICE.get(dport, 'other')
                service_votes[service_str] += 1
                flag_votes[flag_str]       += 1

                if ip.src == ip.dst:           land_count += 1
                if getattr(ip, 'frag', 0) > 0: wrong_frag += 1

            except Exception:
                continue

        if pkts_sent == 0:
            continue

        # Pilih nilai mayoritas
        proto_str   = max(proto_votes,   key=proto_votes.get)
        service_str = max(service_votes, key=service_votes.get)
        flag_str    = max(flag_votes,    key=flag_votes.get)

        proto_enc   = encode_safe(encoders['protocol_type'], proto_str)
        service_enc = encode_safe(encoders['service'], service_str)
        flag_enc    = encode_safe(encoders['flag'], flag_str)

        # Hitung rate
        serr  = min(syn_count / pkts_sent, 1.0)
        rerr  = min(rej_count / pkts_sent, 1.0)
        n_dst = len(dst_ips)
        diff  = min(n_dst / max(pkts_sent, 1), 1.0)
        same  = max(1.0 - diff, 0.0)

        count     = min(pkts_sent, 511)
        srv_count = min(
            sum(1 for p in batch
                if PORT_SERVICE.get(
                    (p[TCP].dport if p.haslayer(TCP) else
                     (p[UDP].dport if p.haslayer(UDP) else 0)),
                    'other') == service_str),
            511
        )

        features = [
            0, proto_enc, service_enc, flag_enc,
            min(total_bytes_sent, 1_000_000),
            min(total_bytes_recv, 1_000_000),
            1 if land_count  > 0 else 0,
            min(wrong_frag, 3),
            1 if urgent_count > 0 else 0,
            0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            count, srv_count,
            round(serr, 4), round(serr, 4),
            round(rerr, 4), round(rerr, 4),
            round(same, 4), round(diff, 4), 0,
            min(n_dst, 255), min(srv_count, 255),
            round(same, 4), round(diff, 4), 0, 0,
            round(serr, 4), round(serr, 4),
            round(rerr, 4), round(rerr, 4),
        ]

        prediction, conf = predict_features(features)
        save_result(
            prediction, conf,
            proto_str, service_str, flag_str,
            'local', f'{n_dst} hosts', 0,
            total_bytes_sent, total_bytes_recv,
            pkts_sent, 0,
            syn_count + rej_count + wrong_frag,
            'scapy',
        )

def _scapy_sniff_loop():
    print('[IDSNETWORK] Monitoring dimulai — MODE: SCAPY (agregasi per 1 detik)')

    agg_thread = threading.Thread(target=_aggregate_and_predict, daemon=True)
    agg_thread.start()

    try:
        sniff(prn=_scapy_callback, store=False,
              stop_filter=lambda _: not is_capturing)
    except Exception as e:
        print(f'[IDSNETWORK] Scapy error: {e}')
        print('[IDSNETWORK] Fallback ke psutil...')
        _psutil_loop()


# ══════════════════════════════════════════════════════════════
# MODE PSUTIL
# ══════════════════════════════════════════════════════════════

def _psutil_loop():
    global is_capturing, prev_stats
    print('[IDSNETWORK] Monitoring dimulai — MODE: PSUTIL')
    prev_stats = None

    while is_capturing:
        try:
            curr = psutil.net_io_counters()
            if prev_stats is None:
                prev_stats = curr
                time.sleep(1)
                continue

            d = {
                'bytes_sent':   max(curr.bytes_sent   - prev_stats.bytes_sent,   0),
                'bytes_recv':   max(curr.bytes_recv   - prev_stats.bytes_recv,   0),
                'packets_sent': max(curr.packets_sent - prev_stats.packets_sent, 0),
                'packets_recv': max(curr.packets_recv - prev_stats.packets_recv, 0),
                'errin':        max(curr.errin        - prev_stats.errin,        0),
                'errout':       max(curr.errout       - prev_stats.errout,       0),
                'dropin':       max(curr.dropin       - prev_stats.dropin,       0),
                'dropout':      max(curr.dropout      - prev_stats.dropout,      0),
            }
            prev_stats = curr

            if d['packets_sent'] == 0 and d['packets_recv'] == 0:
                time.sleep(1)
                continue

            ps   = max(d['packets_sent'], 1)
            pr   = max(d['packets_recv'], 1)
            serr = min(d['errout'] / ps, 1.0)
            rerr = min(d['dropin'] / pr, 1.0)
            diff = min(d['dropout'] / ps, 1.0)
            same = max(1.0 - diff, 0.0)
            flag = 'S0' if serr > 0.5 else ('REJ' if rerr > 0.5 else 'SF')

            features = [
                0,
                encode_safe(encoders['protocol_type'], 'tcp'),
                encode_safe(encoders['service'], 'http'),
                encode_safe(encoders['flag'], flag),
                min(d['bytes_sent'],   1_000_000),
                min(d['bytes_recv'],   1_000_000),
                0, min(d['errin'] + d['errout'], 3), 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                min(d['packets_sent'], 511),
                min(d['packets_recv'], 511),
                serr, serr, rerr, rerr, same, diff, 0,
                min(d['packets_sent'], 255),
                min(d['packets_recv'], 255),
                same, diff, 0, 0, serr, serr, rerr, rerr,
            ]

            prediction, conf = predict_features(features)
            save_result(
                prediction, conf,
                'tcp', 'http', flag,
                'localhost', 'network', 80,
                d['bytes_sent'],   d['bytes_recv'],
                d['packets_sent'], d['packets_recv'],
                d['errin'] + d['errout'],
                'psutil',
            )

        except Exception as e:
            print(f'[IDSNETWORK] Error psutil: {e}')
        time.sleep(1)


# ══════════════════════════════════════════════════════════════
# PUBLIC API
# ══════════════════════════════════════════════════════════════

def start_sniff(mode='psutil', interface=None):
    global is_capturing, monitor_mode
    is_capturing = True
    monitor_mode = mode
    _pkt_buffer.clear()

    if mode == 'scapy' and SCAPY_AVAILABLE:
        _scapy_sniff_loop()
    else:
        if mode == 'scapy' and not SCAPY_AVAILABLE:
            print('[IDSNETWORK] Scapy tidak tersedia, fallback ke psutil')
        _psutil_loop()

def stop_sniff():
    global is_capturing
    is_capturing = False
    # results_log TIDAK di-clear — history tetap tersimpan
    print('[IDSNETWORK] Monitoring dihentikan.')

def get_mode():        return monitor_mode
def scapy_available(): return SCAPY_AVAILABLE