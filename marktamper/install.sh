#!/usr/bin/env bash
# Install marktamper as a global command so it runs anywhere on Kali.
#   ./install.sh          -> installs to /usr/local/bin/marktamper
#   ./install.sh ~/bin     -> installs to a custom dir (must be on your PATH)
set -e

SRC="$(cd "$(dirname "$0")" && pwd)/marktamper.py"
DEST_DIR="${1:-/usr/local/bin}"
DEST="$DEST_DIR/marktamper"

# dependency: requests
if ! python3 -c "import requests" 2>/dev/null; then
    echo "[*] installing python3 requests..."
    pip3 install --quiet requests 2>/dev/null \
        || sudo apt-get install -y python3-requests 2>/dev/null \
        || { echo "[!] install 'requests' manually: pip3 install requests"; exit 1; }
fi

# install (sudo only if the target dir isn't writable)
if [ -w "$DEST_DIR" ]; then
    install -m 755 "$SRC" "$DEST"
else
    sudo install -m 755 "$SRC" "$DEST"
fi

echo "[+] installed: $DEST"
echo "[+] run anywhere:  marktamper --wizard -u http://TARGET/login"
