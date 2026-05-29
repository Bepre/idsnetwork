import pandas as pd

# Nama kolom dataset NSL-KDD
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

# Load dataset
df = pd.read_csv("dataset/KDDTrain+.TXT", names=col_names)

# === CEK 1: Jumlah baris & kolom ===
print("=" * 40)
print("JUMLAH BARIS & KOLOM:")
print(df.shape)  # harusnya (125973, 43)

# === CEK 2: 5 baris pertama ===
print("\n5 BARIS PERTAMA:")
print(df.head())

# === CEK 3: Jenis serangan & jumlahnya ===
print("\nDISTRIBUSI LABEL SERANGAN:")
print(df['label'].value_counts())

# === CEK 4: Ada data kosong atau tidak ===
print("\nMISSING VALUES:")
print(df.isnull().sum().sum(), "missing values ditemukan")

print("=" * 40)
print("✅ Dataset berhasil dibaca!")