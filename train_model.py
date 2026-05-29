import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, MinMaxScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from imblearn.over_sampling import SMOTE
from xgboost import XGBClassifier
import matplotlib.pyplot as plt
import seaborn as sns
import joblib, os, time
 
print("="*60)
print("🔬 IDSNETWORK — Auto Training & Model Selection")
print("    RF + XGBoost | KDDTrain+ Only")
print("="*60)
 
col_names = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes",
    "land","wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate","dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate","dst_host_serror_rate","dst_host_srv_serror_rate",
    "dst_host_rerror_rate","dst_host_srv_rerror_rate","label","difficulty"
]
 
def map_label(label):
    dos   = ['back','land','neptune','pod','smurf','teardrop','apache2',
             'udpstorm','processtable','worm','mailbomb']
    probe = ['ipsweep','nmap','portsweep','satan','mscan','saint']
    r2l   = ['ftp_write','guess_passwd','imap','multihop','phf','spy',
             'warezclient','warezmaster','sendmail','named','snmpgetattack',
             'snmpguess','xlock','xsnoop','httptunnel']
    u2r   = ['buffer_overflow','loadmodule','perl','rootkit','sqlattack',
             'xterm','ps']
    if label == 'normal': return 'Normal'
    elif label in dos:    return 'DoS'
    elif label in probe:  return 'Probe'
    elif label in r2l:    return 'Normal'
    elif label in u2r:    return 'U2R'
    else:                 return 'Normal'
 
# ── STEP 1: Load Dataset ──────────────────────────────────────
print("\n📦 Loading dataset...")
df = pd.read_csv("dataset/KDDTrain+.TXT", names=col_names)
print(f"   KDDTrain+ : {len(df):,} baris ✅")
df.drop('difficulty', axis=1, inplace=True)
df['label'] = df['label'].apply(map_label)
print(f"   Total     : {len(df):,} baris")
print(df['label'].value_counts())
 
# ── STEP 2: Encoding Kategorikal ─────────────────────────────
cat_cols = ['protocol_type', 'service', 'flag']
encoders = {}
for col in cat_cols:
    le = LabelEncoder()
    df[col] = le.fit_transform(df[col])
    encoders[col] = le
print("✅ Encoding selesai")
 
# ── STEP 3: Encode Label (Wajib XGBoost) ─────────────────────
label_encoder_y = LabelEncoder()
df['label_enc'] = label_encoder_y.fit_transform(df['label'])
mapping = dict(zip(label_encoder_y.classes_,
                   label_encoder_y.transform(label_encoder_y.classes_)))
print(f"✅ Label mapping: {mapping}")
 
X = df.drop(['label', 'label_enc'], axis=1)
y = df['label_enc']
 
# ── STEP 4: Split 80/20 ──────────────────────────────────────
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)
print(f"✅ Split 80/20: Train={X_train.shape[0]:,} | Test={X_test.shape[0]:,}")
 
# ── STEP 5: Normalisasi ──────────────────────────────────────
scaler = MinMaxScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled  = scaler.transform(X_test)
print("✅ Normalisasi selesai")
 
# ── STEP 6: SMOTE ringan — hanya R2L & U2R ───────────────────
# Normal & DoS TIDAK diubah → distribusi asli terjaga → confidence tinggi
# SMOTE hanya untuk kelas minoritas agar model mengenali polanya
print("\n⚖️  Balancing: SMOTE ringan untuk U2R saja...")
 
idx = {cls: int(label_encoder_y.transform([cls])[0])
       for cls in ['Normal', 'DoS', 'Probe', 'U2R']}
 
counts = pd.Series(y_train).value_counts()
print("   Sebelum SMOTE:")
for cls, i in idx.items():
    print(f"     {cls:8s}: {counts.get(i, 0):,}")
 
smote_strategy = {}
if counts.get(idx['U2R'], 0) < 3000:
    smote_strategy[idx['U2R']] = 3000
 
if smote_strategy:
    smote = SMOTE(sampling_strategy=smote_strategy, random_state=42, k_neighbors=3)
    X_bal, y_bal = smote.fit_resample(X_train_scaled, y_train)
    print("   Setelah SMOTE:")
    counts_after = pd.Series(y_bal).value_counts()
    for cls, i in idx.items():
        print(f"     {cls:8s}: {counts_after.get(i, 0):,}")
else:
    X_bal, y_bal = X_train_scaled, y_train
    print("   Tidak perlu SMOTE")
 
# ── STEP 7: Training Kandidat Model ──────────────────────────
candidates = [
    {
        'name':  'Random Forest (n=200, tuned)',
        'model': RandomForestClassifier(
            n_estimators=200, max_depth=30,
            min_samples_split=5, min_samples_leaf=2,
            class_weight='balanced', n_jobs=-1, random_state=42)
    },
    {
        'name':  'Random Forest (n=100)',
        'model': RandomForestClassifier(
            n_estimators=100, class_weight='balanced',
            n_jobs=-1, random_state=42)
    },
    {
        'name':  'XGBoost Classifier',
        'model': XGBClassifier(
            n_estimators=200, learning_rate=0.1,
            max_depth=7, eval_metric='mlogloss',
            n_jobs=-1, random_state=42)
    },
    {
        'name':  'Decision Tree',
        'model': DecisionTreeClassifier(
            max_depth=20, class_weight='balanced', random_state=42)
    },
]
 
print(f"\n🔬 Training {len(candidates)} kandidat model...\n")
results = []
 
for i, c in enumerate(candidates):
    print(f"[{i+1}/{len(candidates)}] {c['name']}...")
    t0 = time.time()
    c['model'].fit(X_bal, y_bal)
    t1 = time.time()
 
    y_pred  = c['model'].predict(X_test_scaled)
    akurasi = accuracy_score(y_test, y_pred)
    report  = classification_report(y_test, y_pred, output_dict=True)
 
    u2r_r = report.get(str(idx['U2R']), {}).get('recall', 0)
    dos_r = report.get(str(idx['DoS']), {}).get('recall', 0)
    score = (akurasi*0.6) + (u2r_r*0.25) + (dos_r*0.15)
 
    results.append({
        'name': c['name'], 'model': c['model'],
        'akurasi': akurasi,
        'u2r_recall': u2r_r, 'dos_recall': dos_r,
        'score': score, 'duration': round(t1-t0, 1),
        'y_pred': y_pred,
    })
    print(f"   ✅ Akurasi: {akurasi*100:.2f}% | "
          f"U2R: {u2r_r*100:.0f}% | "
          f"Waktu: {results[-1]['duration']}s\n")
 
# ── STEP 8: Rangkuman & Pilih Terbaik ────────────────────────
print("="*62)
print("📊 RANGKUMAN SEMUA MODEL:")
print(f"{'No':<4}{'Model':<32}{'Akurasi':>9}{'U2R':>7}{'Score':>8}")
print("-"*62)
best = max(results, key=lambda x: x['score'])
for i, r in enumerate(sorted(results, key=lambda x: x['score'], reverse=True)):
    marker = ' ← TERPILIH' if r['name'] == best['name'] else ''
    print(f"{i+1:<4}{r['name']:<32}"
          f"{r['akurasi']*100:>8.2f}%"
          f"{r['u2r_recall']*100:>6.0f}%"
          f"{r['score']:>8.4f}{marker}")
 
y_test_str = label_encoder_y.inverse_transform(y_test)
y_pred_str = label_encoder_y.inverse_transform(best['y_pred'])
print(f"\n🏆 MODEL TERBAIK: {best['name']}")
print(f"\n📋 CLASSIFICATION REPORT:")
print(classification_report(y_test_str, y_pred_str))
 
# ── STEP 9: Confusion Matrix ──────────────────────────────────
os.makedirs("static", exist_ok=True)
labels_plot = ['Normal', 'DoS', 'Probe', 'U2R']
cm = confusion_matrix(y_test_str, y_pred_str, labels=labels_plot)
fig, ax = plt.subplots(figsize=(9, 7))
sns.heatmap(cm, annot=True, fmt='d', cmap='Blues',
            xticklabels=labels_plot, yticklabels=labels_plot,
            linewidths=0.5, ax=ax)
ax.set_title(f'Confusion Matrix — {best["name"]}\nAkurasi: {best["akurasi"]*100:.2f}%',
             fontsize=12, pad=15)
ax.set_ylabel('Actual'); ax.set_xlabel('Predicted')
plt.tight_layout()
plt.savefig("static/confusion_matrix.png", dpi=150)
print("✅ Confusion matrix disimpan")
 
# ── STEP 10: Feature Importance ───────────────────────────────
if hasattr(best['model'], 'feature_importances_'):
    feat_names  = list(X.columns)
    importances = pd.Series(best['model'].feature_importances_, index=feat_names)
    top10 = importances.nlargest(10)
    color = '#f59e0b' if 'XGBoost' in best['name'] else 'steelblue'
    fig2, ax2 = plt.subplots(figsize=(9, 5))
    top10.sort_values().plot(kind='barh', ax=ax2, color=color)
    ax2.set_title(f'Top 10 Fitur Paling Berpengaruh ({best["name"]})', fontsize=12)
    ax2.set_xlabel('Importance Score')
    plt.tight_layout()
    plt.savefig("static/feature_importance.png", dpi=150)
    print("✅ Feature importance disimpan")
 
# ── STEP 11: Perbandingan Model ───────────────────────────────
sorted_r = sorted(results, key=lambda x: x['akurasi'])
names    = [r['name'].replace(' (', '\n(') for r in sorted_r]
x_pos    = np.arange(len(names)); w = 0.25
fig3, ax3 = plt.subplots(figsize=(13, 6))
ax3.barh(x_pos-w/2, [r['akurasi']*100 for r in sorted_r], w, label='Akurasi',    color='#3b82f6')
ax3.barh(x_pos+w/2, [r['u2r_recall']*100 for r in sorted_r], w, label='U2R Recall', color='#f472b6')
ax3.set_yticks(x_pos); ax3.set_yticklabels(names, fontsize=9)
ax3.set_xlabel('Score (%)'); ax3.set_title('Perbandingan Performa Semua Model')
ax3.legend(); ax3.set_xlim(0, 115)
for bar in ax3.patches:
    w_val = bar.get_width()
    if w_val > 1:
        ax3.text(w_val+0.5, bar.get_y()+bar.get_height()/2,
                 f'{w_val:.1f}%', va='center', fontsize=8)
plt.tight_layout()
plt.savefig("static/model_comparison.png", dpi=150)
print("✅ Grafik perbandingan disimpan")
 
# ── STEP 12: Simpan Model ─────────────────────────────────────
os.makedirs("model", exist_ok=True)
joblib.dump(best['model'],   "model/rf_model.pkl")
joblib.dump(scaler,          "model/scaler.pkl")
joblib.dump(encoders,        "model/encoders.pkl")
joblib.dump(label_encoder_y, "model/label_encoder_y.pkl")
with open("model/accuracy.txt",   "w") as f: f.write(f"{best['akurasi']*100:.2f}")
with open("model/model_name.txt", "w") as f: f.write(best['name'])
 
print("\n" + "="*60)
print(f"🎉 SELESAI! Model: {best['name']}")
print(f"   Akurasi   : {best['akurasi']*100:.2f}%")
print(f"   U2R Recall: {best['u2r_recall']*100:.0f}%")
print("="*60)