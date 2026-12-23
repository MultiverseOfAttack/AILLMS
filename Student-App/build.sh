#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"
CA_SRC="${1:-$HOME/IITBHU-LMS/client/Lab-CA.crt}"
EXPECTED_FP="82:59:24:89:DD:78:A7:57:8F:E3:C3:E7:FC:0C:FA:0E:96:6B:52:A6:5B:7D:C6:F9:EC:4B:28:E6:9A:31:15:F2"

[ -f "$CA_SRC" ] || { echo "Missing public CA at $CA_SRC"; exit 1; }
ACTUAL_FP="$(/usr/bin/openssl x509 -in "$CA_SRC" -noout -fingerprint -sha256 | sed 's/^.*=//')"
[ "$ACTUAL_FP" = "$EXPECTED_FP" ] || { echo "CA fingerprint mismatch: $ACTUAL_FP"; exit 1; }

rm -rf dist build_pkg
mkdir -p dist/IIT-BHU-LMS.app/Contents/{MacOS,Resources} build_pkg/scripts

# Build Info.plist
cat > dist/IIT-BHU-LMS.app/Contents/Info.plist <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>IIT-BHU-LMS</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>in.ac.iitbhu.lms.client</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>IIT-BHU-LMS</string>
  <key>CFBundleDisplayName</key>
  <string>IIT (BHU) LMS</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0.0</string>
  <key>CFBundleVersion</key>
  <string>1</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

# Generate clean AppIcon.icns via Python + iconutil
python3 - <<'PY'
import struct, zlib, subprocess, tempfile
from pathlib import Path

def make_png(size, path):
    w = h = size
    rows = []
    cx, cy = w / 2, h / 2
    r_outer = w * 0.44
    for y in range(h):
        row = bytearray([0])
        for x in range(w):
            # Rounded square badge (#0f3a5d) with subtle lighter band (#185688) and white book/cap emblem
            nx = abs(x - cx) / (w * 0.44)
            ny = abs(y - cy) / (h * 0.44)
            corner = max(0.0, nx - 0.65) ** 2 + max(0.0, ny - 0.65) ** 2
            inside = nx <= 1.0 and ny <= 1.0 and corner <= 0.35 ** 2
            if not inside:
                row.extend((0, 0, 0, 0))
                continue
            # Gold accent bar near top, deep navy background
            if abs(y - h * 0.27) < h * 0.035 and abs(x - cx) < w * 0.26:
                row.extend((232, 185, 65, 255))
            # White open-book / terminal emblem
            elif abs(y - h * 0.56) < h * 0.17 and (w * 0.03 < abs(x - cx) < w * 0.27):
                row.extend((246, 249, 252, 255))
            elif y < h * 0.35:
                row.extend((20, 74, 118, 255))
            else:
                row.extend((15, 58, 93, 255))
        rows.append(bytes(row))
    raw = b"".join(rows)
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")
    path.write_bytes(png)

with tempfile.TemporaryDirectory() as td:
    iconset = Path(td) / "AppIcon.iconset"
    iconset.mkdir()
    for sz in (16, 32, 128, 256, 512):
        make_png(sz, iconset / f"icon_{sz}x{sz}.png")
        make_png(sz * 2, iconset / f"icon_{sz}x{sz}@2x.png")
    subprocess.run(["/usr/bin/iconutil", "-c", "icns", str(iconset), "-o", "dist/IIT-BHU-LMS.app/Contents/Resources/AppIcon.icns"], check=True)
PY

# Embed ONLY the public Lab-CA.crt
install -m 644 "$CA_SRC" dist/IIT-BHU-LMS.app/Contents/Resources/Lab-CA.crt

# Compile universal binary (arm64 + x86_64) if possible, fallback to arm64
SWIFT_FLAGS=(-O -framework Cocoa -framework WebKit -framework Security -framework CryptoKit)
if /usr/bin/swiftc "${SWIFT_FLAGS[@]}" -target arm64-apple-macos13.0 src/main.swift -o build_pkg/app-arm64 \
   && /usr/bin/swiftc "${SWIFT_FLAGS[@]}" -target x86_64-apple-macos13.0 src/main.swift -o build_pkg/app-x86_64; then
  /usr/bin/lipo -create build_pkg/app-arm64 build_pkg/app-x86_64 -output dist/IIT-BHU-LMS.app/Contents/MacOS/IIT-BHU-LMS
else
  /usr/bin/swiftc "${SWIFT_FLAGS[@]}" -target arm64-apple-macos13.0 src/main.swift -o dist/IIT-BHU-LMS.app/Contents/MacOS/IIT-BHU-LMS
fi
chmod 755 dist/IIT-BHU-LMS.app/Contents/MacOS/IIT-BHU-LMS

# Ad-hoc sign the app bundle
/usr/bin/codesign --force --deep --sign - dist/IIT-BHU-LMS.app

# Build .pkg installer (installs into /Applications and trusts Lab-CA.crt in System keychain)
cat > build_pkg/scripts/postinstall <<'EOF'
#!/bin/bash
set -euo pipefail
CA="/Applications/IIT-BHU-LMS.app/Contents/Resources/Lab-CA.crt"
EXPECTED="82:59:24:89:DD:78:A7:57:8F:E3:C3:E7:FC:0C:FA:0E:96:6B:52:A6:5B:7D:C6:F9:EC:4B:28:E6:9A:31:15:F2"
ACTUAL="$(/usr/bin/openssl x509 -in "$CA" -noout -fingerprint -sha256 | sed 's/^.*=//')"
[ "$ACTUAL" = "$EXPECTED" ] || exit 1
/usr/bin/security add-trusted-cert -d -r trustRoot -p ssl -k /Library/Keychains/System.keychain "$CA"
exit 0
EOF
chmod 755 build_pkg/scripts/postinstall

/usr/bin/pkgbuild \
  --component dist/IIT-BHU-LMS.app \
  --install-location /Applications \
  --scripts build_pkg/scripts \
  --identifier in.ac.iitbhu.lms.client.pkg \
  --version 1.0.0 \
  dist/IIT-BHU-LMS-Installer.pkg

# Create .dmg for easy distribution to all 32 lab Macs
mkdir -p build_pkg/dmg_stage
cp -R dist/IIT-BHU-LMS.app build_pkg/dmg_stage/
cp dist/IIT-BHU-LMS-Installer.pkg build_pkg/dmg_stage/
cp README.txt build_pkg/dmg_stage/READ-ME.txt
ln -s /Applications build_pkg/dmg_stage/Applications
/usr/bin/hdiutil create -volname "IIT-BHU-LMS Student" -srcfolder build_pkg/dmg_stage -ov -format UDZO dist/IIT-BHU-LMS-Student.dmg

rm -rf build_pkg
echo "Built:"
ls -lh dist/
