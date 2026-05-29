import psutil
import joblib
import numpy as np
import pandas as pd
from datetime import datetime
import time

# ── Nama fitur sesuai urutan training (fix MinMaxScaler warning) ──
FEATURE_NAMES = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes",
    "land","wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate","dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate","dst_host_serror_rate","dst_host_srv_serror_rate",
    "dst_host_rerror_rate","dst_host_srv_rerror_rate"
]

# ── Load model & semua encoder ──
model    = joblib.load("model/rf_model.pkl")
scaler   = joblib.load("model/scaler.pkl")
encoders = joblib.load("model/encoders.pkl")

try:
    label_encoder_y = joblib.load("model/label_encoder_y.pkl")
    USE_LABEL_ENCODER = True
except FileNotFoundError:
    label_encoder_y = None
    USE_LABEL_ENCODER = False

# ── State global ──
results_log  = []
is_capturing = False
prev_stats   = None

def encode_safe(encoder, val, default=0):
    try:    return int(encoder.transform([val])[0])
    except: return default

def decode_prediction(raw_pred):
    if USE_LABEL_ENCODER and label_encoder_y is not None:
        try:
            return str(label_encoder_y.inverse_transform([int(raw_pred)])[0])
        except Exception:
            pass
    return str(raw_pred)

def get_network_delta():
    global prev_stats
    curr = psutil.net_io_counters()
    if prev_stats is None:
        prev_stats = curr
        time.sleep(1)
        curr = psutil.net_io_counters()
    delta = {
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
    return delta

def derive_features(delta):
    pkts_sent = max(delta['packets_sent'], 1)
    pkts_recv = max(delta['packets_recv'], 1)

    serror_rate = min(delta['errout']  / pkts_sent, 1.0)
    rerror_rate = min(delta['dropin']  / pkts_recv, 1.0)
    diff_srv    = min(delta['dropout'] / pkts_sent, 1.0)
    same_srv    = max(1.0 - diff_srv, 0.0)
    wrong_frag  = min(delta['errin'] + delta['errout'], 3)

    if serror_rate > 0.5:
        proto = 'tcp'; flag = 'S0'
    elif rerror_rate > 0.5:
        proto = 'tcp'; flag = 'REJ'
    else:
        proto = 'tcp'; flag = 'SF'

    service     = 'http'
    proto_enc   = encode_safe(encoders['protocol_type'], proto)
    service_enc = encode_safe(encoders['service'], service)
    flag_enc    = encode_safe(encoders['flag'], flag)

    count              = min(delta['packets_sent'], 511)
    srv_count          = min(delta['packets_recv'], 511)
    src_bytes          = min(delta['bytes_sent'], 1_000_000)
    dst_bytes          = min(delta['bytes_recv'], 1_000_000)
    dst_host_count     = min(count, 255)
    dst_host_srv_count = min(srv_count, 255)

    features = [
        0, proto_enc, service_enc, flag_enc,
        src_bytes, dst_bytes,
        0, wrong_frag, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        count, srv_count,
        serror_rate, serror_rate, rerror_rate, rerror_rate,
        same_srv, diff_srv, 0,
        dst_host_count, dst_host_srv_count,
        same_srv, diff_srv, 0, 0,
        serror_rate, serror_rate, rerror_rate, rerror_rate,
    ]
    return features, proto, service, flag, delta

def predict_from_stats():
    global is_capturing
    icon_map = {'Normal':'✅','DoS':'🚨','Probe':'⚠️','R2L':'🔓','U2R':'💀'}

    while is_capturing:
        try:
            delta = get_network_delta()
            if delta['packets_sent'] == 0 and delta['packets_recv'] == 0:
                time.sleep(1)
                continue

            features, proto, service, flag, d = derive_features(delta)

            # FIX: pakai DataFrame dengan nama kolom → tidak ada warning scaler
            df_rt  = pd.DataFrame([features], columns=FEATURE_NAMES)
            scaled = scaler.transform(df_rt)

            raw_pred   = model.predict(scaled)[0]
            proba      = model.predict_proba(scaled)[0]
            conf       = round(float(np.max(proba)) * 100, 1)
            prediction = decode_prediction(raw_pred)

            ts = datetime.now().strftime('%H:%M:%S')
            result = {
                'time':       ts,
                'prediction': prediction,
                'confidence': conf,
                'proto':      proto,
                'service':    service,
                'flag':       flag,
                'src_ip':     'localhost',
                'dst_ip':     'network',
                'dport':      80,
                'icon':       icon_map.get(prediction, '❓'),
                'bytes_sent': f"{d['bytes_sent']:,}",
                'bytes_recv': f"{d['bytes_recv']:,}",
                'pkts_sent':  int(d['packets_sent']),
                'pkts_recv':  int(d['packets_recv']),
                'errors':     int(d['errin'] + d['errout']),
            }
            results_log.append(result)
            if len(results_log) > 100:
                results_log.pop(0)

            print(f"[{ts}] {icon_map.get(prediction,'❓')} {prediction} ({conf}%) | "
                  f"↑{d['bytes_sent']} ↓{d['bytes_recv']} bytes/s")

        except Exception as e:
            print(f"[IDSNetwork] Error: {e}")
        time.sleep(1)

def start_sniff(interface=None):
    global is_capturing, prev_stats
    is_capturing = True
    prev_stats   = None
    print("[IDSNetwork] Monitoring jaringan dimulai (psutil)...")
    predict_from_stats()

def stop_sniff():
    global is_capturing
    is_capturing = False
    results_log.clear()
    print("[IDSNetwork] Monitoring dihentikan.")