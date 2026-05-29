import sys, os

# ── Deteksi mode: .exe (PyInstaller) atau .py biasa ──────────
if getattr(sys, 'frozen', False):
    BASE_DIR   = os.path.dirname(sys.executable)  # folder IDSNETWORK.exe
    BUNDLE_DIR = sys._MEIPASS                      # folder _internal\ (templates, static)
else:
    BASE_DIR   = os.path.dirname(os.path.abspath(__file__))
    BUNDLE_DIR = BASE_DIR

os.chdir(BASE_DIR)

from flask import Flask, render_template, request, jsonify, send_file, make_response
import joblib, numpy as np, pandas as pd
import threading, io, csv, json
from datetime import datetime
from collections import Counter

from packet_detector import (start_sniff, stop_sniff, results_log,
                              is_capturing, scapy_available, get_mode)
import packet_detector as pd_module

# ── Flask: templates & static dari _internal\, model dari folder exe ──
app = Flask(__name__,
            template_folder=os.path.join(BUNDLE_DIR, 'templates'),
            static_folder=os.path.join(BUNDLE_DIR, 'static'))

# ── Load model ────────────────────────────────────────────────
MODEL_DIR = os.path.join(BASE_DIR, 'model')

model    = joblib.load(os.path.join(MODEL_DIR, 'rf_model.pkl'))
scaler   = joblib.load(os.path.join(MODEL_DIR, 'scaler.pkl'))
encoders = joblib.load(os.path.join(MODEL_DIR, 'encoders.pkl'))

try:
    label_encoder_y   = joblib.load(os.path.join(MODEL_DIR, 'label_encoder_y.pkl'))
    USE_LABEL_ENCODER = True
except FileNotFoundError:
    label_encoder_y   = None
    USE_LABEL_ENCODER = False

try:
    with open(os.path.join(MODEL_DIR, 'accuracy.txt')) as f:
        ACCURACY = f.read().strip()
except:
    ACCURACY = '99.94'

try:
    with open(os.path.join(MODEL_DIR, 'model_name.txt')) as f:
        MODEL_NAME = f.read().strip()
except:
    MODEL_NAME = 'XGBoost Classifier'

# ── Opsi form ─────────────────────────────────────────────────
PROTOCOL_OPTIONS = ['tcp', 'udp', 'icmp']
SERVICE_OPTIONS  = ['http', 'ftp', 'smtp', 'ssh', 'dns', 'ftp_data',
                    'other', 'private', 'telnet', 'pop_3', 'domain_u', 'imap4']
FLAG_OPTIONS     = ['SF', 'S0', 'REJ', 'RSTO', 'RSTR', 'SH', 'S1', 'S2', 'S3', 'OTH']

# ── Preset skenario ───────────────────────────────────────────
PRESETS = {
    'normal': {
        'label': 'Normal Traffic', 'protocol_type': 'tcp', 'service': 'http', 'flag': 'SF',
        'duration': 0, 'src_bytes': 232, 'dst_bytes': 8153, 'land': 0, 'wrong_fragment': 0,
        'urgent': 0, 'hot': 0, 'num_failed_logins': 0, 'logged_in': 1, 'num_compromised': 0,
        'root_shell': 0, 'su_attempted': 0, 'num_root': 0, 'num_file_creations': 0,
        'num_shells': 0, 'num_access_files': 0, 'num_outbound_cmds': 0, 'is_host_login': 0,
        'is_guest_login': 0, 'count': 5, 'srv_count': 5, 'serror_rate': 0, 'srv_serror_rate': 0,
        'rerror_rate': 0, 'srv_rerror_rate': 0, 'same_srv_rate': 1, 'diff_srv_rate': 0,
        'srv_diff_host_rate': 0, 'dst_host_count': 255, 'dst_host_srv_count': 255,
        'dst_host_same_srv_rate': 1, 'dst_host_diff_srv_rate': 0,
        'dst_host_same_src_port_rate': 0.03, 'dst_host_srv_diff_host_rate': 0.04,
        'dst_host_serror_rate': 0, 'dst_host_srv_serror_rate': 0,
        'dst_host_rerror_rate': 0, 'dst_host_srv_rerror_rate': 0,
    },
    'dos': {
        'label': 'DoS Attack (Neptune)', 'protocol_type': 'tcp', 'service': 'private', 'flag': 'S0',
        'duration': 0, 'src_bytes': 0, 'dst_bytes': 0, 'land': 0, 'wrong_fragment': 0,
        'urgent': 0, 'hot': 0, 'num_failed_logins': 0, 'logged_in': 0, 'num_compromised': 0,
        'root_shell': 0, 'su_attempted': 0, 'num_root': 0, 'num_file_creations': 0,
        'num_shells': 0, 'num_access_files': 0, 'num_outbound_cmds': 0, 'is_host_login': 0,
        'is_guest_login': 0, 'count': 255, 'srv_count': 255, 'serror_rate': 1, 'srv_serror_rate': 1,
        'rerror_rate': 0, 'srv_rerror_rate': 0, 'same_srv_rate': 1, 'diff_srv_rate': 0,
        'srv_diff_host_rate': 0, 'dst_host_count': 255, 'dst_host_srv_count': 255,
        'dst_host_same_srv_rate': 1, 'dst_host_diff_srv_rate': 0,
        'dst_host_same_src_port_rate': 1, 'dst_host_srv_diff_host_rate': 0,
        'dst_host_serror_rate': 1, 'dst_host_srv_serror_rate': 1,
        'dst_host_rerror_rate': 0, 'dst_host_srv_rerror_rate': 0,
    },
    'probe': {
        'label': 'Probe Attack (Port Scan)', 'protocol_type': 'tcp', 'service': 'private', 'flag': 'REJ',
        'duration': 0, 'src_bytes': 0, 'dst_bytes': 0, 'land': 0, 'wrong_fragment': 0,
        'urgent': 0, 'hot': 0, 'num_failed_logins': 0, 'logged_in': 0, 'num_compromised': 0,
        'root_shell': 0, 'su_attempted': 0, 'num_root': 0, 'num_file_creations': 0,
        'num_shells': 0, 'num_access_files': 0, 'num_outbound_cmds': 0, 'is_host_login': 0,
        'is_guest_login': 0, 'count': 10, 'srv_count': 10, 'serror_rate': 0, 'srv_serror_rate': 0,
        'rerror_rate': 1, 'srv_rerror_rate': 1, 'same_srv_rate': 0.1, 'diff_srv_rate': 0.9,
        'srv_diff_host_rate': 0.5, 'dst_host_count': 255, 'dst_host_srv_count': 10,
        'dst_host_same_srv_rate': 0.04, 'dst_host_diff_srv_rate': 0.6,
        'dst_host_same_src_port_rate': 0.5, 'dst_host_srv_diff_host_rate': 0.5,
        'dst_host_serror_rate': 0, 'dst_host_srv_serror_rate': 0,
        'dst_host_rerror_rate': 1, 'dst_host_srv_rerror_rate': 1,
    },
    'u2r': {
        'label': 'U2R Attack (Buffer Overflow)', 'protocol_type': 'tcp', 'service': 'telnet', 'flag': 'SF',
        'duration': 407, 'src_bytes': 1244, 'dst_bytes': 9320, 'land': 0, 'wrong_fragment': 0,
        'urgent': 0, 'hot': 31, 'num_failed_logins': 0, 'logged_in': 1, 'num_compromised': 3,
        'root_shell': 1, 'su_attempted': 0, 'num_root': 3, 'num_file_creations': 1,
        'num_shells': 0, 'num_access_files': 1, 'num_outbound_cmds': 0, 'is_host_login': 0,
        'is_guest_login': 0, 'count': 1, 'srv_count': 1, 'serror_rate': 0, 'srv_serror_rate': 0,
        'rerror_rate': 0, 'srv_rerror_rate': 0, 'same_srv_rate': 1, 'diff_srv_rate': 0,
        'srv_diff_host_rate': 0, 'dst_host_count': 255, 'dst_host_srv_count': 1,
        'dst_host_same_srv_rate': 0, 'dst_host_diff_srv_rate': 0.01,
        'dst_host_same_src_port_rate': 0, 'dst_host_srv_diff_host_rate': 0,
        'dst_host_serror_rate': 0, 'dst_host_srv_serror_rate': 0,
        'dst_host_rerror_rate': 0, 'dst_host_srv_rerror_rate': 0,
    },
}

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

STYLE_MAP = {'Normal': 'normal', 'DoS': 'dos', 'Probe': 'probe', 'U2R': 'u2r'}

STYLES = {
    'Normal': ('normal', '✅', 'Traffic ini NORMAL — tidak ada serangan terdeteksi.'),
    'DoS':    ('dos',    '🚨', 'Terdeteksi serangan DoS (Denial of Service)!'),
    'Probe':  ('probe',  '⚠️',  'Terdeteksi aktivitas Probe (Port Scanning)!'),
    'U2R':    ('u2r',    '💀', 'Terdeteksi serangan U2R (User to Root)!'),
}

COMMON = dict(
    protocol_options=PROTOCOL_OPTIONS,
    service_options=SERVICE_OPTIONS,
    flag_options=FLAG_OPTIONS,
    presets=PRESETS,
    accuracy=ACCURACY,
    model_name=MODEL_NAME,
    scapy_available=scapy_available(),
)

# ── Helpers ───────────────────────────────────────────────────
def sanitize(obj):
    if isinstance(obj, dict):        return {k: sanitize(v) for k, v in obj.items()}
    if isinstance(obj, list):        return [sanitize(v) for v in obj]
    if isinstance(obj, np.integer):  return int(obj)
    if isinstance(obj, np.floating): return float(obj)
    if isinstance(obj, np.ndarray):  return obj.tolist()
    return obj

def get_float(form, key, default=0.0):
    val = form.get(key, '').strip()
    try:   return float(val) if val else default
    except: return default

def format_history(log_list):
    out = []
    for i, e in enumerate(log_list, 1):
        pred = e.get('prediction', '')
        out.append({
            'id':         i,
            'timestamp':  e.get('time', '-'),
            'prediction': pred,
            'confidence': e.get('confidence', 0),
            'style':      STYLE_MAP.get(pred, 'normal'),
            'icon':       e.get('icon', '❓'),
            'protocol':   e.get('proto', '-'),
            'service':    e.get('service', '-'),
            'flag':       e.get('flag', '-'),
            'src_bytes':  e.get('bytes_sent', '0'),
            'dst_bytes':  e.get('bytes_recv', '0'),
            'mode':       e.get('mode', '-'),
        })
    return out

def do_predict(form):
    try:    pe = int(encoders['protocol_type'].transform([form.get('protocol_type', 'tcp')])[0])
    except: pe = 0
    try:    se = int(encoders['service'].transform([form.get('service', 'http')])[0])
    except: se = 0
    try:    fe = int(encoders['flag'].transform([form.get('flag', 'SF')])[0])
    except: fe = 0

    features = {
        'duration':                    get_float(form, 'duration'),
        'protocol_type':               pe,
        'service':                     se,
        'flag':                        fe,
        'src_bytes':                   get_float(form, 'src_bytes'),
        'dst_bytes':                   get_float(form, 'dst_bytes'),
        'land':                        get_float(form, 'land'),
        'wrong_fragment':              get_float(form, 'wrong_fragment'),
        'urgent':                      get_float(form, 'urgent'),
        'hot':                         get_float(form, 'hot'),
        'num_failed_logins':           get_float(form, 'num_failed_logins'),
        'logged_in':                   get_float(form, 'logged_in'),
        'num_compromised':             get_float(form, 'num_compromised'),
        'root_shell':                  get_float(form, 'root_shell'),
        'su_attempted':                get_float(form, 'su_attempted'),
        'num_root':                    get_float(form, 'num_root'),
        'num_file_creations':          get_float(form, 'num_file_creations'),
        'num_shells':                  get_float(form, 'num_shells'),
        'num_access_files':            get_float(form, 'num_access_files'),
        'num_outbound_cmds':           get_float(form, 'num_outbound_cmds'),
        'is_host_login':               get_float(form, 'is_host_login'),
        'is_guest_login':              get_float(form, 'is_guest_login'),
        'count':                       get_float(form, 'count'),
        'srv_count':                   get_float(form, 'srv_count'),
        'serror_rate':                 get_float(form, 'serror_rate'),
        'srv_serror_rate':             get_float(form, 'srv_serror_rate'),
        'rerror_rate':                 get_float(form, 'rerror_rate'),
        'srv_rerror_rate':             get_float(form, 'srv_rerror_rate'),
        'same_srv_rate':               get_float(form, 'same_srv_rate'),
        'diff_srv_rate':               get_float(form, 'diff_srv_rate'),
        'srv_diff_host_rate':          get_float(form, 'srv_diff_host_rate'),
        'dst_host_count':              get_float(form, 'dst_host_count'),
        'dst_host_srv_count':          get_float(form, 'dst_host_srv_count'),
        'dst_host_same_srv_rate':      get_float(form, 'dst_host_same_srv_rate'),
        'dst_host_diff_srv_rate':      get_float(form, 'dst_host_diff_srv_rate'),
        'dst_host_same_src_port_rate': get_float(form, 'dst_host_same_src_port_rate'),
        'dst_host_srv_diff_host_rate': get_float(form, 'dst_host_srv_diff_host_rate'),
        'dst_host_serror_rate':        get_float(form, 'dst_host_serror_rate'),
        'dst_host_srv_serror_rate':    get_float(form, 'dst_host_srv_serror_rate'),
        'dst_host_rerror_rate':        get_float(form, 'dst_host_rerror_rate'),
        'dst_host_srv_rerror_rate':    get_float(form, 'dst_host_srv_rerror_rate'),
    }

    df_in    = pd.DataFrame([features])
    scaled   = scaler.transform(df_in)
    raw_pred = model.predict(scaled)[0]
    proba    = model.predict_proba(scaled)[0]
    conf     = round(float(np.max(proba)) * 100, 1)

    if USE_LABEL_ENCODER and label_encoder_y is not None:
        try:    prediction = label_encoder_y.inverse_transform([int(raw_pred)])[0]
        except: prediction = str(raw_pred)
    else:
        prediction = str(raw_pred)

    return prediction, conf, features


# ══════════════════════════════════════════════════════════════
# ROUTES
# ══════════════════════════════════════════════════════════════

@app.route('/')
def index():
    return render_template('index.html', result=None, form_data=None, **COMMON)


@app.route('/predict', methods=['POST'])
def predict():
    try:
        prediction, confidence, features = do_predict(request.form)
        style, icon, desc = STYLES.get(prediction, ('normal', '❓', '-'))
        return render_template('index.html',
            result=prediction, style=style, icon=icon,
            desc=desc, confidence=confidence,
            form_data=request.form.to_dict(), **COMMON)
    except Exception as e:
        return render_template('index.html',
            result='ERROR', style='error', icon='❌',
            desc=f'Error: {str(e)}', confidence=0,
            form_data=request.form.to_dict(), **COMMON)


# ── History ───────────────────────────────────────────────────
@app.route('/history')
def get_history():
    data = format_history(list(results_log))
    return jsonify(sanitize(list(reversed(data))))

@app.route('/clear-history', methods=['POST'])
def clear_history():
    results_log.clear()
    return jsonify({'status': 'cleared'})


# ── Export ────────────────────────────────────────────────────
@app.route('/export-csv')
def export_csv():
    if not results_log:
        return jsonify({'error': 'Belum ada data monitoring. Jalankan monitor real-time dulu.'}), 400

    data   = format_history(list(results_log))
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['No', 'Waktu', 'Prediksi', 'Confidence (%)', 'Protokol',
                     'Service', 'Flag', 'Bytes Sent', 'Bytes Recv', 'Mode'])
    for e in data:
        writer.writerow([
            e.get('id', ''),         e.get('timestamp', ''),
            e.get('prediction', ''), e.get('confidence', ''),
            e.get('protocol', ''),   e.get('service', ''),
            e.get('flag', ''),       e.get('src_bytes', ''),
            e.get('dst_bytes', ''),  e.get('mode', ''),
        ])

    output.seek(0)
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')
    response = make_response(output.getvalue())
    response.headers['Content-Type'] = 'text/csv'
    response.headers['Content-Disposition'] = f'attachment; filename=IDSNETWORK_Monitoring_{ts}.csv'
    return response


@app.route('/export-pdf')
def export_pdf():
    if not results_log:
        return '<h2>Belum ada data monitoring. Jalankan monitor real-time dulu.</h2>', 400

    data     = format_history(list(results_log))
    ts_now   = datetime.now().strftime('%d/%m/%Y %H:%M:%S')
    normal   = sum(1 for e in data if e.get('prediction') == 'Normal')
    threats  = len(data) - normal
    mode_txt = get_mode().upper()

    rows_html = ''
    for e in data:
        color = {'normal': '#34d399', 'dos': '#f87171',
                 'probe': '#fbbf24', 'u2r': '#f472b6'}.get(e.get('style', ''), '#94a3b8')
        rows_html += f"""<tr>
          <td>{e.get('id','')}</td>
          <td>{e.get('timestamp','')}</td>
          <td><span style="color:{color};font-weight:bold">{e.get('icon','')} {e.get('prediction','')}</span></td>
          <td>{e.get('confidence','')}%</td>
          <td>{e.get('protocol','')}</td>
          <td>{e.get('service','')}</td>
          <td>{e.get('flag','')}</td>
          <td>{e.get('src_bytes','')}</td>
          <td>{e.get('dst_bytes','')}</td>
          <td>{e.get('mode','')}</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="id"><head><meta charset="UTF-8">
<title>IDSNETWORK — Laporan Monitoring</title>
<style>
  body {{ font-family: Arial, sans-serif; font-size: 12px; margin: 20px; color: #111; }}
  h1   {{ color: #0ea5e9; font-size: 18px; }}
  h3   {{ color: #555; font-size: 13px; margin: 4px 0; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 16px; }}
  th {{ background: #1e293b; color: #fff; padding: 8px 6px; text-align: left; font-size: 11px; }}
  td {{ border-bottom: 1px solid #ddd; padding: 6px; font-size: 11px; }}
  tr:nth-child(even) {{ background: #f8fafc; }}
  .summary {{ display: flex; gap: 16px; margin: 12px 0; flex-wrap: wrap; }}
  .card     {{ border: 1px solid #ddd; border-radius: 6px; padding: 8px 16px; text-align: center; }}
  .card-num {{ font-size: 20px; font-weight: bold; }}
  @media print {{ button {{ display: none; }} }}
</style>
</head><body>
<h1>🔐 IDSNETWORK — Laporan Monitoring Real-Time</h1>
<h3>Model: {MODEL_NAME} | Akurasi: {ACCURACY}% | Dataset: NSL-KDD | Mode: {mode_txt}</h3>
<h3>Dicetak: {ts_now} | Total: {len(data)} entri monitoring</h3>
<div class="summary">
  <div class="card"><div class="card-num" style="color:#94a3b8">{len(data)}</div><div>Total</div></div>
  <div class="card"><div class="card-num" style="color:#34d399">{normal}</div><div>Normal</div></div>
  <div class="card"><div class="card-num" style="color:#f87171">{threats}</div><div>Threats</div></div>
</div>
<button onclick="window.print()" style="padding:8px 20px;background:#0ea5e9;color:#fff;border:none;border-radius:6px;cursor:pointer;font-size:13px;">
  🖨️ Cetak / Save as PDF
</button>
<table><thead><tr>
  <th>No</th><th>Waktu</th><th>Prediksi</th><th>Confidence</th>
  <th>Protokol</th><th>Service</th><th>Flag</th>
  <th>Bytes Sent</th><th>Bytes Recv</th><th>Mode</th>
</tr></thead>
<tbody>{rows_html}</tbody></table>
<script>window.onload = function() {{ window.print(); }}</script>
</body></html>"""

    return make_response(html, 200, {'Content-Type': 'text/html; charset=utf-8'})


# ── Real-time monitor ─────────────────────────────────────────
capture_thread = None

@app.route('/start-capture', methods=['POST'])
def start_capture():
    global capture_thread
    mode = request.json.get('mode', 'psutil') if request.is_json else 'psutil'
    if not pd_module.is_capturing:
        capture_thread = threading.Thread(
            target=start_sniff, args=(mode,), daemon=True)
        capture_thread.start()
    return jsonify({'status': 'started', 'mode': mode})

@app.route('/stop-capture', methods=['POST'])
def stop_capture():
    stop_sniff()
    return jsonify({'status': 'stopped'})

@app.route('/realtime-results')
def realtime_results():
    latest = results_log[-20:] if results_log else []
    return jsonify(list(reversed(sanitize(list(latest)))))

@app.route('/realtime-stats')
def realtime_stats():
    data = results_log[-1000:] if results_log else []
    if not data:
        return jsonify({'total': 0, 'normal': 0, 'threats': 0,
                        'dos': 0, 'probe': 0, 'r2l': 0, 'u2r': 0, 'mode': get_mode()})
    counts  = Counter(r['prediction'] for r in data)
    threats = sum(v for k, v in counts.items() if k != 'Normal')
    return jsonify({
        'total':   int(len(results_log)),
        'normal':  int(counts.get('Normal', 0)),
        'threats': int(threats),
        'dos':     int(counts.get('DoS', 0)),
        'probe':   int(counts.get('Probe', 0)),
        'r2l':     int(counts.get('R2L', 0)),
        'u2r':     int(counts.get('U2R', 0)),
        'mode':    get_mode(),
    })

@app.route('/monitor-info')
def monitor_info():
    return jsonify({
        'scapy_available': scapy_available(),
        'current_mode':    get_mode(),
        'is_capturing':    pd_module.is_capturing,
    })


# ── API Mobile (Android) ──────────────────────────────────────
@app.route('/api/mobile-stats')
def api_mobile_stats():
    data   = list(results_log)
    counts = Counter(r['prediction'] for r in data)
    threats = sum(v for k, v in counts.items() if k != 'Normal')

    recent = []
    for e in reversed(data[-20:]):
        recent.append({
            'time':       e.get('time', '-'),
            'prediction': e.get('prediction', '-'),
            'confidence': e.get('confidence', 0),
            'proto':      e.get('proto', '-'),
            'service':    e.get('service', '-'),
            'flag':       e.get('flag', '-'),
            'icon':       e.get('icon', '❓'),
            'mode':       e.get('mode', '-'),
            'bytes_sent': e.get('bytes_sent', '0'),
            'bytes_recv': e.get('bytes_recv', '0'),
        })

    return jsonify(sanitize({
        'stats': {
            'total':   len(data),
            'normal':  int(counts.get('Normal', 0)),
            'threats': int(threats),
            'dos':     int(counts.get('DoS', 0)),
            'probe':   int(counts.get('Probe', 0)),
            'u2r':     int(counts.get('U2R', 0)),
        },
        'recent':       recent,
        'is_capturing': pd_module.is_capturing,
        'mode':         get_mode(),
        'model':        MODEL_NAME,
        'accuracy':     ACCURACY,
    }))

@app.route('/api/status')
def api_status():
    return jsonify({
        'status':   'online',
        'app':      'IDSNETWORK',
        'model':    MODEL_NAME,
        'accuracy': ACCURACY,
        'version':  '1.0.0',
    })


# ── Entry point (development) ─────────────────────────────────
if __name__ == '__main__':
    app.run(debug=True, use_reloader=False)