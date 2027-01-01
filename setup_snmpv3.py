#!/usr/bin/env python3
import argparse
import shlex
import subprocess
import sys


def run_ssh(target: str, remote_cmd: str, check: bool = True) -> subprocess.CompletedProcess:
    """Execute a bash command remotely over SSH with interactive TTY for sudo."""
    cmd = ["ssh", "-t", target, f"bash -c {shlex.quote(remote_cmd)}"]
    return subprocess.run(cmd, text=True, check=check)


def detect_os(target: str) -> str:
    """Detect remote OS via uname -s."""
    result = subprocess.run(
        ["ssh", target, "uname -s"],
        capture_output=True,
        text=True,
        check=True,
    )
    os_name = result.stdout.strip()
    if os_name == "Darwin":
        return "macos"
    elif os_name == "Linux":
        return "linux"
    else:
        raise RuntimeError(f"Unsupported OS: {os_name}")


def build_macos_script(user: str, auth_pass: str, priv_pass: str) -> str:
    return f"""
set -e
echo "[*] Stopping snmpd..."
sudo launchctl bootout system /System/Library/LaunchDaemons/org.net-snmp.snmpd.plist 2>/dev/null || true

echo "[*] Configuring SNMPv3 user '{user}'..."
sudo mkdir -p /var/db/net-snmp /etc/snmp
sudo touch /var/db/net-snmp/snmpd.conf
sudo sed -i '' '/^createUser {user} /d; /^usmUser .* "{user}"/d' /var/db/net-snmp/snmpd.conf
echo 'createUser {user} SHA "{auth_pass}" AES "{priv_pass}"' | sudo tee -a /var/db/net-snmp/snmpd.conf >/dev/null
sudo chmod 600 /var/db/net-snmp/snmpd.conf

[ -f /etc/snmp/snmpd.conf ] && sudo cp -n /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.bak
printf "rouser {user} priv\\n" | sudo tee /etc/snmp/snmpd.conf >/dev/null
sudo chmod 600 /etc/snmp/snmpd.conf

echo "[*] Starting snmpd..."
sudo launchctl load -w /System/Library/LaunchDaemons/org.net-snmp.snmpd.plist
echo "[+] macOS SNMPv3 configuration complete."
"""


def build_ubuntu_script(user: str, auth_pass: str, priv_pass: str) -> str:
    return f"""
set -e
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
echo 'createUser {user} SHA "{auth_pass}" AES "{priv_pass}"' | sudo tee -a /var/lib/snmp/snmpd.conf >/dev/null
sudo chmod 600 /var/lib/snmp/snmpd.conf

[ -f /etc/snmp/snmpd.conf ] && sudo cp -n /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.bak
cat << 'EOF' | sudo tee /etc/snmp/snmpd.conf >/dev/null
agentaddress  udp:161,udp6:161
rouser {user} priv
EOF
sudo chmod 600 /etc/snmp/snmpd.conf

echo "[*] Enabling and starting snmpd..."
sudo systemctl enable --now snmpd
echo "[+] Ubuntu SNMPv3 configuration complete."
"""


def main():
    parser = argparse.ArgumentParser(description="Configure SNMPv3 (authPriv) on macOS or Ubuntu via SSH.")
    parser.add_argument("target", help="SSH target (e.g., user@192.168.1.50)")
    parser.add_argument("--user", default="netrecon", help="SNMPv3 username (default: netrecon)")
    parser.add_argument("--authpass", required=True, help="SNMPv3 SHA authentication passphrase (min 8 chars)")
    parser.add_argument("--privpass", required=True, help="SNMPv3 AES privacy passphrase (min 8 chars)")
    args = parser.parse_args()

    if len(args.authpass) < 8 or len(args.privpass) < 8:
        sys.exit("Error: AuthPass and PrivPass must each be at least 8 characters.")

    try:
        print(f"[*] Detecting OS on {args.target}...")
        os_type = detect_os(args.target)
        print(f"[*] Detected {os_type}.")

        if os_type == "macos":
            remote_script = build_macos_script(args.user, args.authpass, args.privpass)
        else:
            remote_script = build_ubuntu_script(args.user, args.authpass, args.privpass)

        run_ssh(args.target, remote_script)

    except subprocess.CalledProcessError as e:
        sys.exit(f"SSH command failed with exit code {e.returncode}")
    except Exception as e:
        sys.exit(f"Error: {e}")


if __name__ == "__main__":
    main()
