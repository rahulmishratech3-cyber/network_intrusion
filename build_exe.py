import os
import sys
import subprocess
import shutil

def build():
    print("=======================================================")
    print("   NIDS Enterprise Standalone Executable Builder       ")
    print("=======================================================")

    # 1. Build React Frontend
    print("[1/3] Building React Frontend Dist Bundle...")
    frontend_dir = os.path.join(os.path.dirname(__file__), "frontend")
    if os.path.exists(frontend_dir):
        npm_cmd = "npm.cmd" if sys.platform == "win32" else "npm"
        res = subprocess.run([npm_cmd, "run", "build"], cwd=frontend_dir, shell=True)
        if res.returncode != 0:
            print("[!] Failed to build React frontend bundle.")
            return False

    # 2. PyInstaller Command
    print("[2/3] Freezing Python Backend & Assets into Standalone EXE...")
    
    datas = [
        ("rules", "rules"),
        ("frontend/dist", "frontend/dist"),
    ]

    datas_args = []
    for src, dst in datas:
        if os.path.exists(src):
            datas_args.extend(["--add-data", f"{src};{dst}"])

    hidden_imports = [
        "scapy.layers.inet", "scapy.layers.l2", "scapy.layers.dns",
        "sklearn", "sklearn.ensemble", "sklearn.ensemble._isolation_forest",
        "sklearn.svm", "sklearn.neighbors", "joblib",
        "engineio.async_drivers.threading", "sqlite3", "werkzeug.security",
        "eventlet", "gevent", "flask_socketio"
    ]

    hidden_args = []
    for imp in hidden_imports:
        hidden_args.extend(["--hidden-import", imp])

    pyinstaller_cmd = [
        sys.executable, "-m", "PyInstaller",
        "--name=NIDS_Enterprise",
        "--distpath=dist/NIDS_App",
        "--onedir",
        "--noconfirm",
        "--clean",
        *datas_args,
        *hidden_args,
        "app.py"
    ]


    print("[*] Running PyInstaller command...")
    res = subprocess.run(pyinstaller_cmd)
    if res.returncode != 0:
        print("[!] PyInstaller build failed.")
        return False

    print("=======================================================")
    print("[3/3] BUILD SUCCESSFUL!")
    print("[*] Standalone package location: dist/NIDS_Enterprise/")
    print("=======================================================")
    return True

if __name__ == "__main__":
    build()
