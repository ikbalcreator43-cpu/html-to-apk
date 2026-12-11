from __future__ import annotations

import os
import io
import re
import json
import time
import base64
import shutil
import struct
import hashlib
import zipfile
import datetime
import subprocess
from pathlib import Path
from typing import Optional

from flask import (
    Flask, request, jsonify, send_file,
    render_template_string, abort, Response
)

# ─────────────────────────────────────────────────────────────────────────────
# Paths
# ─────────────────────────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).resolve().parent
BUILD_TOOLS = PROJECT_ROOT / "build_tools"
AAPT2 = BUILD_TOOLS / "aapt2"
D8_JAR = BUILD_TOOLS / "d8.jar"
APKSIGNER_JAR = BUILD_TOOLS / "apksigner-lib.jar"
ANDROID_JAR = BUILD_TOOLS / "android.jar"
KEYSTORE = BUILD_TOOLS / "debug.keystore"
KEYSTORE_ALIAS = "bardom-debug"
KEYSTORE_PASS = "bardom123"

WORK_DIR = PROJECT_ROOT / "_work"
OUTPUT_DIR = PROJECT_ROOT / "_output"
WORK_DIR.mkdir(parents=True, exist_ok=True)
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

_JDK_DIR: Optional[Path] = None


def _ensure_jdk() -> bool:
    global _JDK_DIR
    try:
        r = subprocess.run(["javac", "-version"], capture_output=True, timeout=10)
        if r.returncode == 0:
            return True
    except Exception:
        pass

    cache_marker = WORK_DIR / "jdk_path.txt"
    if cache_marker.exists():
        saved = cache_marker.read_text().strip()
        if saved and Path(saved).exists():
            os.environ["PATH"] = saved + os.pathsep + os.environ.get("PATH", "")
            try:
                r = subprocess.run(["javac", "-version"], capture_output=True, timeout=10)
                if r.returncode == 0:
                    _JDK_DIR = Path(saved).parent
                    return True
            except Exception:
                pass

    jh = os.environ.get("JAVA_HOME")
    if jh and (Path(jh) / "bin" / "javac").exists():
        os.environ["PATH"] = str(Path(jh) / "bin") + os.pathsep + os.environ.get("PATH", "")
        _JDK_DIR = Path(jh)
        cache_marker.write_text(str(Path(jh) / "bin"))
        return True

    import urllib.request, tarfile
    jdk_base = WORK_DIR / "jdk"
    jdk_base.mkdir(parents=True, exist_ok=True)
    tar_path = jdk_base / "jdk.tar.gz"
    url = ("https://github.com/adoptium/temurin21-binaries/releases/download/"
           "jdk-21.0.5%2B11/OpenJDK21U-jdk_x64_linux_hotspot_21.0.5_11.tar.gz")
    try:
        if not tar_path.exists() or tar_path.stat().st_size < 1_000_000:
            print("[JDK] Downloading Temurin 21 (200MB)…", flush=True)
            urllib.request.urlretrieve(url, tar_path)
        with tarfile.open(tar_path, "r:gz") as tf:
            tf.extractall(jdk_base)
        for d in jdk_base.iterdir():
            if d.is_dir() and (d / "bin" / "javac").exists():
                _JDK_DIR = d
                cache_marker.write_text(str(d / "bin"))
                os.environ["PATH"] = str(d / "bin") + os.pathsep + os.environ.get("PATH", "")
                os.environ["JAVA_HOME"] = str(d)
                print(f"[JDK] Ready: {d}", flush=True)
                return True
    except Exception as e:
        print(f"[JDK] download failed: {e}", flush=True)
    return False


def _ensure_aapt2() -> bool:
    if not AAPT2.exists():
        return False
    try:
        os.chmod(AAPT2, 0o755)
    except Exception:
        pass
    try:
        r = subprocess.run([str(AAPT2), "version"], capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def _ensure_keystore() -> None:
    if KEYSTORE.exists():
        return
    KEYSTORE.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([
        "keytool", "-genkeypair",
        "-keystore", str(KEYSTORE),
        "-alias", KEYSTORE_ALIAS,
        "-keypass", KEYSTORE_PASS,
        "-storepass", KEYSTORE_PASS,
        "-keyalg", "RSA", "-keysize", "2048",
        "-validity", "10000",
        "-dname", "CN=HTML to APK, OU=Mobile Apps, O=HTMLtoAPK, L=Riyadh, ST=Riyadh, C=SA",
    ], check=True, capture_output=True)


def _sanitize_app_name(s: str) -> str:
    s = (s or "").strip() or "MyApp"
    s = re.sub(r"[^A-Za-z0-9 _-]", "", s)
    return s[:30] or "MyApp"


def _sanitize_package(s: str) -> str:
    s = (s or "").strip().lower() or "com.htmltoapk.app"
    s = re.sub(r"[^a-z0-9_.]", "", s)
    if not re.match(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$", s):
        s = "com.htmltoapk.app"
    return s


def _sanitize_filename(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]", "_", s)
    return s or "app"


def _generate_icon_png(seed: str, size: int = 192) -> bytes:
    import zlib
    h = hashlib.md5(seed.encode()).digest()
    r, g, b = min(255, h[0] + 60), min(255, h[1] + 60), min(255, h[2] + 60)

    def _chunk(t: bytes, d: bytes) -> bytes:
        c = t + d
        return struct.pack(">I", len(d)) + c + struct.pack(">I", zlib.crc32(c) & 0xffffffff)

    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = _chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
    raw = bytearray()
    cx = cy = size // 2
    radius = size // 3
    for y in range(size):
        raw.append(0)
        for x in range(size):
            if ((x - cx) ** 2 + (y - cy) ** 2) ** 0.5 < radius:
                raw.extend([255, 255, 255])
            else:
                raw.extend([r, g, b])
    idat = _chunk(b"IDAT", zlib.compress(bytes(raw), 9))
    iend = _chunk(b"IEND", b"")
    return sig + ihdr + idat + iend


def _write_manifest(src_dir: Path, package: str, version_code: int,
                    version_name: str, app_name: str) -> None:
    manifest = f'''<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{package}"
    android:versionCode="{version_code}"
    android:versionName="{version_name}">

    <uses-permission android:name="android.permission.INTERNET" />

    <application
        android:label="@string/app_name"
        android:icon="@mipmap/ic_launcher"
        android:allowBackup="true"
        android:usesCleartextTraffic="true"
        android:theme="@android:style/Theme.Material.NoActionBar"
        android:hardwareAccelerated="true">

        <activity
            android:name=".MainActivity"
            android:exported="true"
            android:configChanges="orientation|screenSize|keyboardHidden">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
'''
    (src_dir / "AndroidManifest.xml").write_text(manifest, encoding="utf-8")


def _write_strings(res_dir: Path, app_name: str) -> None:
    vals = res_dir / "values"
    vals.mkdir(parents=True, exist_ok=True)
    (vals / "strings.xml").write_text(
        f'<?xml version="1.0" encoding="utf-8"?>\n<resources>\n'
        f'    <string name="app_name">{app_name}</string>\n'
        f'</resources>\n', encoding="utf-8")


def _write_layout(res_dir: Path) -> None:
    layout = res_dir / "layout"
    layout.mkdir(parents=True, exist_ok=True)
    (layout / "activity_main.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<FrameLayout xmlns:android="http://schemas.android.com/apk/res/android"\n'
        '    android:layout_width="match_parent"\n'
        '    android:layout_height="match_parent">\n'
        '    <WebView\n'
        '        android:id="@+id/webview"\n'
        '        android:layout_width="match_parent"\n'
        '        android:layout_height="match_parent" />\n'
        '</FrameLayout>\n', encoding="utf-8")


def _write_icons(res_dir: Path, seed: str, icon_bytes: Optional[bytes] = None) -> None:
    densities = {
        "mipmap-mdpi": 48, "mipmap-hdpi": 72, "mipmap-xhdpi": 96,
        "mipmap-xxhdpi": 144, "mipmap-xxxhdpi": 192,
    }
    base_img = None
    resample_filter = None
    if icon_bytes:
        try:
            from PIL import Image, ImageOps
            img = Image.open(io.BytesIO(icon_bytes))
            img = ImageOps.exif_transpose(img).convert("RGBA")
            w, h = img.size
            if w > 0 and h > 0:
                side = min(w, h)
                left = (w - side) // 2
                top = (h - side) // 2
                base_img = img.crop((left, top, left + side, top + side))
                resample_filter = getattr(getattr(Image, "Resampling", Image), "LANCZOS", Image.BICUBIC)
        except Exception as e:
            print(f"[icon] Fallback ke ikon default: {e}", flush=True)
            base_img = None

    for folder, size in densities.items():
        d = res_dir / folder
        d.mkdir(parents=True, exist_ok=True)
        out_path = d / "ic_launcher.png"
        if base_img is not None:
            resized = base_img.resize((size, size), resample_filter)
            resized.save(out_path, format="PNG")
        else:
            out_path.write_bytes(_generate_icon_png(seed, size))


JAVA_SOURCE = '''package {package_name};

import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.WebSettings;
import android.view.KeyEvent;

public class MainActivity extends Activity {{
    private WebView webView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {{
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        webView = findViewById(R.id.webview);
        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setAllowFileAccess(true);
        s.setAllowContentAccess(true);
        s.setLoadWithOverviewMode(true);
        s.setUseWideViewPort(true);
        s.setCacheMode(WebSettings.LOAD_DEFAULT);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_COMPATIBILITY_MODE);
        webView.setWebViewClient(new WebViewClient());
        webView.loadUrl("file:///android_asset/webapp/index.html");
    }}

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {{
        if (keyCode == KeyEvent.KEYCODE_BACK && webView != null && webView.canGoBack()) {{
            webView.goBack();
            return true;
        }}
        return super.onKeyDown(keyCode, event);
    }}

    @Override protected void onResume() {{ super.onResume(); if (webView != null) webView.onResume(); }}
    @Override protected void onPause()   {{ if (webView != null) webView.onPause(); super.onPause(); }}
}}
'''


def _run(cmd: list[str], cwd: Optional[Path] = None,
         timeout: int = 180) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


def _prepare_project(work_dir: Path, app_name: str, package: str,
                     version_code: int, version_name: str,
                     html_content: str,
                     icon_bytes: Optional[bytes] = None) -> Path:
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True)

    src_main = work_dir / "src" / "main"
    res_dir = src_main / "res"
    java_dir = src_main / "java" / package.replace(".", "/")
    assets_dir = src_main / "assets" / "webapp"

    java_dir.mkdir(parents=True, exist_ok=True)
    assets_dir.mkdir(parents=True, exist_ok=True)
    res_dir.mkdir(parents=True, exist_ok=True)

    _write_manifest(src_main, package, version_code, version_name, app_name)
    _write_strings(res_dir, app_name)
    _write_layout(res_dir)
    _write_icons(res_dir, app_name, icon_bytes)

    (java_dir / "MainActivity.java").write_text(
        JAVA_SOURCE.format(package_name=package), encoding="utf-8")

    (assets_dir / "index.html").write_text(html_content, encoding="utf-8")

    return work_dir


def _compile_resources(project_dir: Path, compiled_zip: Path) -> bool:
    res_dir = project_dir / "src" / "main" / "res"
    res_files = [str(p) for p in sorted(res_dir.rglob("*")) if p.is_file()]
    if not res_files:
        return False
    cmd = [str(AAPT2), "compile", "-o", str(compiled_zip)] + res_files
    rc, _, err = _run(cmd, timeout=60)
    if rc != 0:
        print(f"[aapt2 compile] {err}", flush=True)
    return rc == 0


def _link_apk(project_dir: Path, compiled_zip: Path, output_apk: Path,
              package: str, version_code: int, version_name: str) -> bool:
    manifest = project_dir / "src" / "main" / "AndroidManifest.xml"
    assets_dir = project_dir / "src" / "main" / "assets"
    r_java_dir = project_dir / "build" / "gen" / package.replace(".", "/")
    r_java_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(AAPT2), "link",
        "-o", str(output_apk),
        "--manifest", str(manifest),
        "-I", str(ANDROID_JAR),
        "--min-sdk-version", "24",
        "--target-sdk-version", "34",
        "--version-code", str(version_code),
        "--version-name", version_name,
        "--rename-manifest-package", package,
        "--auto-add-overlay",
        "-A", str(assets_dir),
        "--java", str(r_java_dir.parent),
        str(compiled_zip),
    ]
    rc, _, err = _run(cmd, timeout=60)
    if rc != 0:
        print(f"[aapt2 link] {err}", flush=True)
    return rc == 0


def _compile_java(project_dir: Path, package: str) -> bool:
    if not _ensure_jdk():
        return False
    java_dir = project_dir / "src" / "main" / "java"
    gen_dir = project_dir / "build" / "gen"
    out_classes = project_dir / "build" / "classes"
    out_classes.mkdir(parents=True, exist_ok=True)
    java_files = list(java_dir.rglob("*.java"))
    if gen_dir.exists():
        java_files.extend(gen_dir.rglob("*.java"))
    if not java_files:
        return False
    cmd = [
        "javac", "-source", "17", "-target", "17",
        "-classpath", str(ANDROID_JAR),
        "-d", str(out_classes),
    ] + [str(f) for f in java_files]
    rc, _, err = _run(cmd, timeout=60)
    if rc != 0:
        print(f"[javac] {err}", flush=True)
    return rc == 0


def _make_dex(project_dir: Path, dex_path: Path) -> bool:
    if not _ensure_jdk():
        return False
    classes_dir = project_dir / "build" / "classes"
    class_files = list(classes_dir.rglob("*.class"))
    if not class_files:
        return False
    cmd = [
        "java", "-cp", str(D8_JAR),
        "com.android.tools.r8.D8",
        "--release", "--min-api", "24",
        "--output", str(dex_path.parent),
    ] + [str(f) for f in class_files]
    rc, _, err = _run(cmd, timeout=120)
    if rc != 0:
        print(f"[d8] {err}", flush=True)
    return dex_path.exists()


def _inject_dex(apk_path: Path, dex_path: Path) -> None:
    tmp = apk_path.parent / "tmp_with_dex.apk"
    with zipfile.ZipFile(apk_path, "r") as src, \
         zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in src.infolist():
            if item.filename == "classes.dex":
                continue
            dst.writestr(item, src.read(item.filename))
        dst.write(dex_path, "classes.dex")
    tmp.replace(apk_path)


def _zipalign(in_apk: Path, out_apk: Path, alignment: int = 4) -> None:
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "zipalign", Path(__file__).parent / "zipalign.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.zipalign(in_apk, out_apk, alignment=alignment)


def _sign_apk(apk_path: Path) -> bool:
    if not APKSIGNER_JAR.exists():
        return False
    _ensure_keystore()
    cmd = [
        "java", "-jar", str(APKSIGNER_JAR), "sign",
        "--ks", str(KEYSTORE),
        "--ks-key-alias", KEYSTORE_ALIAS,
        "--ks-pass", f"pass:{KEYSTORE_PASS}",
        "--key-pass", f"pass:{KEYSTORE_PASS}",
        "--v1-signing-enabled", "true",
        "--v2-signing-enabled", "true",
        "--v3-signing-enabled", "true",
        "--v4-signing-enabled", "false",
        str(apk_path),
    ]
    rc, _, err = _run(cmd, timeout=120)
    if rc != 0:
        print(f"[apksigner sign] {err}", flush=True)
        return False
    rc, _, _ = _run([
        "java", "-jar", str(APKSIGNER_JAR), "verify", "--verbose", str(apk_path)
    ], timeout=60)
    return rc == 0


def build_apk_from_html(html_content: str, app_name: str,
                         package_name: Optional[str] = None,
                         version_code: int = 1,
                         version_name: str = "1.0.0",
                         icon_bytes: Optional[bytes] = None) -> dict:
    t0 = time.time()
    app_name = _sanitize_app_name(app_name)
    package = _sanitize_package(package_name or f"com.htmltoapk.{app_name.lower().replace(' ', '_')}")
    version_code = max(1, int(version_code or 1))
    version_name = (version_name or "1.0.0").strip() or "1.0.0"

    if not _ensure_jdk():
        return {"success": False, "error": "Java JDK not available and could not be installed."}
    if not _ensure_aapt2():
        return {"success": False, "error": "aapt2 binary not executable on this server."}
    if not ANDROID_JAR.exists():
        return {"success": False, "error": "android.jar framework missing."}

    build_id = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S") + "_" + hashlib.md5(
        (app_name + package + str(t0)).encode()).hexdigest()[:6]
    work_dir = WORK_DIR / f"build_{build_id}"
    out_dir = OUTPUT_DIR / build_id
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        _prepare_project(work_dir, app_name, package, version_code, version_name, html_content, icon_bytes)

        compiled_zip = work_dir / "build" / "compiled.zip"
        compiled_zip.parent.mkdir(parents=True, exist_ok=True)
        if not _compile_resources(work_dir, compiled_zip):
            return {"success": False, "error": "aapt2 compile failed",
                    "build_id": build_id, "duration_sec": time.time() - t0}

        linked_apk = work_dir / "build" / "linked.apk"
        if not _link_apk(work_dir, compiled_zip, linked_apk,
                         package, version_code, version_name):
            return {"success": False, "error": "aapt2 link failed",
                    "build_id": build_id, "duration_sec": time.time() - t0}

        if not _compile_java(work_dir, package):
            return {"success": False, "error": "javac failed",
                    "build_id": build_id, "duration_sec": time.time() - t0}

        dex_path = work_dir / "build" / "dex" / "classes.dex"
        dex_path.parent.mkdir(parents=True, exist_ok=True)
        if not _make_dex(work_dir, dex_path):
            return {"success": False, "error": "d8 failed",
                    "build_id": build_id, "duration_sec": time.time() - t0}

        final_apk = out_dir / f"{_sanitize_filename(app_name)}.apk"
        shutil.copy2(linked_apk, final_apk)
        _inject_dex(final_apk, dex_path)

        aligned_tmp = final_apk.parent / "_aligned.apk"
        _zipalign(final_apk, aligned_tmp)
        shutil.copy2(aligned_tmp, final_apk)
        aligned_tmp.unlink()

        if not _sign_apk(final_apk):
            return {"success": False, "error": "apksigner failed",
                    "build_id": build_id, "duration_sec": time.time() - t0}

        return {
            "success": True,
            "build_id": build_id,
            "apk_name": final_apk.name,
            "apk_path": str(final_apk),
            "apk_url": f"/download/{build_id}/{final_apk.name}",
            "apk_size": final_apk.stat().st_size,
            "package_name": package,
            "app_name": app_name,
            "version_code": version_code,
            "version_name": version_name,
            "duration_sec": round(time.time() - t0, 2),
            "build_mode": "apk-v3-signed",
            "built_at": datetime.datetime.utcnow().isoformat(timespec="se
