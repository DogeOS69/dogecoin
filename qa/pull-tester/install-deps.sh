#!/bin/bash

# installs test dependencies for Dogecoin Core RPC tests

set -e

# Inside a virtualenv pip refuses --user; install into the venv instead.
# Otherwise install per user, and detect an externally-managed environment (PEP 668).
PIP_ARGS="--user"
if python3 -c "import sys; sys.exit(0 if sys.prefix != sys.base_prefix else 1)" 2>/dev/null; then
    echo "Detected virtualenv at $(python3 -c 'import sys; print(sys.prefix)'); installing into it"
    PIP_ARGS=""
else
    # Check for externally-managed marker
    STDLIB_PATH=$(python3 -c "import sysconfig; print(sysconfig.get_path('stdlib'))")
    if [ -f "$STDLIB_PATH/EXTERNALLY-MANAGED" ]; then
        echo "Detected externally-managed Python environment (PEP 668)"
        PIP_ARGS="--user --break-system-packages"
    fi
fi

# Python version check for asyncore compatibility
PYTHON_VERSION=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
PYTHON_MAJOR=$(echo $PYTHON_VERSION | cut -d. -f1)
PYTHON_MINOR=$(echo $PYTHON_VERSION | cut -d. -f2)

echo "Python version: $PYTHON_VERSION"

# Install pyasyncore for Python 3.12+ (asyncore was removed)
if [ "$PYTHON_MAJOR" -ge 3 ] && [ "$PYTHON_MINOR" -ge 12 ]; then
    echo "Installing pyasyncore for Python 3.12+ compatibility..."
    python3 -m pip install pyasyncore $PIP_ARGS || {
        echo "WARNING: Failed to install pyasyncore via pip."
        echo "On Arch Linux, try: sudo pacman -S python-pyasyncore"
    }
fi

# The scrypt proof-of-work hash comes from Python's hashlib
# (qa/rpc-tests/test_framework/powhash.py); check that it is available.
python3 -c "import hashlib; hashlib.scrypt(b'', salt=b'', n=2, r=1, p=1)" || {
    echo "ERROR: hashlib.scrypt is unavailable. The tests need Python 3.6+ built against OpenSSL 1.1+."
    exit 1
}

echo ""
echo "Dependencies installed successfully!"
echo "Note: You may also need python3-zmq (pyzmq). Install via your package manager:"
echo "  Debian/Ubuntu: sudo apt-get install python3-zmq"
echo "  Arch Linux:    sudo pacman -S python-pyzmq"
echo "  macOS:         pip3 install pyzmq"
