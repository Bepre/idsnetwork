# -*- mode: python ; coding: utf-8 -*-
import os
from PyInstaller.utils.hooks import collect_dynamic_libs, collect_data_files

block_cipher = None

# ── XGBoost: kumpulkan DLL + semua data files (VERSION, dll) ──
xgb_binaries = collect_dynamic_libs('xgboost')
xgb_datas    = collect_data_files('xgboost')   # ← INI yang kurang sebelumnya

# Fallback manual DLL kalau collect_dynamic_libs kosong
import xgboost as _xgb
_xgb_dir = os.path.dirname(_xgb.__file__)
_xgb_dll  = os.path.join(_xgb_dir, 'lib', 'xgboost.dll')
if os.path.exists(_xgb_dll) and not xgb_binaries:
    xgb_binaries = [(_xgb_dll, 'xgboost/lib')]

a = Analysis(
    ['launcher.py'],
    pathex=['.'],
    binaries=xgb_binaries,
    datas=[
        ('templates',            'templates'),
        ('static',               'static'),
        ('model',                'model'),
        ('packet_detector.py',   '.'),
        ('realtime_detector.py', '.'),
        *xgb_datas,              # ← tambahkan VERSION + data files XGBoost
    ],
    hiddenimports=[
        # sklearn
        'sklearn', 'sklearn.ensemble', 'sklearn.ensemble._forest',
        'sklearn.tree', 'sklearn.tree._classes',
        'sklearn.preprocessing', 'sklearn.metrics',
        'sklearn.utils._cython_blas',
        'sklearn.neighbors.typedefs',
        'sklearn.neighbors._partition_nodes',
        'sklearn.utils._weight_vector',
        # xgboost
        'xgboost', 'xgboost.sklearn', 'xgboost.core',
        'xgboost.training', 'xgboost.compat',
        # scipy
        'scipy', 'scipy.sparse', 'scipy.sparse._compressed',
        'scipy.sparse._csr', 'scipy.sparse._csc',
        'scipy._lib', 'scipy._lib._util',
        'scipy._lib.array_api_compat',
        'scipy._lib.array_api_compat.numpy',
        'scipy._lib.array_api_compat.numpy.fft',
        'scipy._lib.array_api_compat.numpy.linalg',
        'scipy._lib.array_api_compat.numpy.testing',
        'scipy.special', 'scipy.special._ufuncs',
        # core
        'pandas', 'numpy', 'joblib',
        'flask', 'flask.templating', 'jinja2',
        'psutil', 'matplotlib', 'seaborn',
        'imblearn',
        'pkg_resources', 'pkg_resources.py2_warn',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['tkinter', 'PyQt5', 'wx'],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    name='IDSNETWORK',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=True,
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)

coll = COLLECT(
    exe, a.binaries, a.zipfiles, a.datas,
    strip=False, upx=True, upx_exclude=[],
    name='IDSNETWORK',
)