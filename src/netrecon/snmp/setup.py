"""``netrecon-snmp setup``: configure SNMPv3 (authPriv) on a macOS or Linux machine over SSH."""

import argparse
import re
import shlex
import subprocess
import sys
from collections.abc import Callable

from netrecon.snmp import PROG

# The user name goes into sed patterns and snmpd.conf unquoted.
USER_PATTERN = re.compile(r"[A-Za-z0-9_.-]+")
# snmpd.conf quotes passphrases with double quotes and has no escapes.
FORBIDDEN_IN_PASSPHRASE = frozenset('"\\\n\r')

# set -e exits without saying why, so name the command that failed.
STRICT = """set -e
trap 'echo "[!] Failed: $BASH_COMMAND" >&2' ERR"""
# Test for the backup rather than use cp -n, which exits 1 on macOS when the
# backup already exists, so only the first run would have succeeded.
BACKUP_CONF = """if [ -f /etc/snmp/snmpd.conf ] && [ ! -e /etc/snmp/snmpd.conf.bak ]; then
    sudo cp /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.bak
fi"""

Run = Callable[..., subprocess.CompletedProcess[str]]


def detect_os(target: str, run: Run) -> str:
    """Detect the remote OS with ``uname -s``."""
    result = run(["ssh", target, "uname -s"], capture_output=True, text=True, check=True)
    os_name = result.stdout.strip()
    if os_name == "Darwin":
        return "macos"
    if os_name == "Linux":
        return "linux"
    raise RuntimeError(f"unsupported OS: {os_name}")


def create_user_line(user: str, auth_pass: str, priv_pass: str) -> str:
    """The persistent snmpd.conf line that snmpd turns into a usmUser on start."""
    return shlex.quote(f'createUser {user} SHA "{auth_pass}" AES "{priv_pass}"')


def build_macos_script(user: str, auth_pass: str, priv_pass: str) -> str:
    return f"""
{STRICT}
echo "[*] Stopping snmpd..."
sudo launchctl bootout system /System/Library/LaunchDaemons/org.net-snmp.snmpd.plist 2>/dev/null || true

echo "[*] Configuring SNMPv3 user '{user}'..."
sudo mkdir -p /var/db/net-snmp /etc/snmp
sudo touch /var/db/net-snmp/snmpd.conf
sudo sed -i '' '/^createUser {user} /d; /^usmUser .* "{user}"/d' /var/db/net-snmp/snmpd.conf
echo {create_user_line(user, auth_pass, priv_pass)} | sudo tee -a /var/db/net-snmp/snmpd.conf >/dev/null
sudo chmod 600 /var/db/net-snmp/snmpd.conf

{BACKUP_CONF}
printf "rouser {user} priv\\n" | sudo tee /etc/snmp/snmpd.conf >/dev/null
sudo chmod 600 /etc/snmp/snmpd.conf

echo "[*] Starting snmpd..."
sudo launchctl load -w /System/Library/LaunchDaemons/org.net-snmp.snmpd.plist
echo "[+] macOS SNMPv3 configuration complete."
"""


def build_ubuntu_script(user: str, auth_pass: str, priv_pass: str) -> str:
    return f"""
{STRICT}
if ! command -v snmpd >/dev/null 2>&1; then
    echo "[*] Installing snmpd..."
    sudo apt-get update -qq && sudo apt-get install -y -qq snmpd snmp
fi

echo "[*] Stopping snmpd..."
sudo systemctl stop snmpd || true

echo "[*] Configuring SNMPv3 user '{user}'..."
sudo mkdir -p /var/lib/snmp /etc/snmp
sudo touch /var/lib/snmp/snmpd.conf
sudo sed -i '/^createUser {user} /d; /^usmUser .* "{user}"/d' /var/lib/snmp/snmpd.conf
echo {create_user_line(user, auth_pass, priv_pass)} | sudo tee -a /var/lib/snmp/snmpd.conf >/dev/null
sudo chmod 600 /var/lib/snmp/snmpd.conf

{BACKUP_CONF}
cat << 'EOF' | sudo tee /etc/snmp/snmpd.conf >/dev/null
agentaddress  udp:161,udp6:161
rouser {user} priv
EOF
sudo chmod 600 /etc/snmp/snmpd.conf

echo "[*] Enabling and starting snmpd..."
sudo systemctl enable --now snmpd
echo "[+] Ubuntu SNMPv3 configuration complete."
"""


def validate(user: str, auth_pass: str, priv_pass: str) -> str | None:
    """Return why the arguments can't go into snmpd.conf, or None if they can."""
    if not USER_PATTERN.fullmatch(user):
        return "the user name may only contain letters, digits, '_', '.' and '-'"
    for name, passphrase in (("authentication", auth_pass), ("privacy", priv_pass)):
        if FORBIDDEN_IN_PASSPHRASE.intersection(passphrase):
            return f"the {name} passphrase may not contain double quotes, backslashes or line breaks"
    return None


def main(args: argparse.Namespace, run: Run = subprocess.run) -> int:
    problem = validate(args.user, args.authpass, args.privpass)
    if problem is not None:
        print(f"{PROG}: {problem}", file=sys.stderr)
        return 2
    try:
        print(f"[*] Detecting OS on {args.target}...")
        os_type = detect_os(args.target, run)
        print(f"[*] Detected {os_type}.")
        build = build_macos_script if os_type == "macos" else build_ubuntu_script
        remote_script = build(args.user, args.authpass, args.privpass)
        # -t gives sudo a terminal to ask for a password on.
        run(["ssh", "-t", args.target, f"bash -c {shlex.quote(remote_script)}"], text=True, check=True)
    except subprocess.CalledProcessError as e:
        print(f"{PROG}: SSH command failed with exit code {e.returncode}", file=sys.stderr)
        return 1
    except RuntimeError as e:
        print(f"{PROG}: {e}", file=sys.stderr)
        return 1
    return 0
