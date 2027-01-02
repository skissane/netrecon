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
MIN_PASSPHRASE = 8

# set -e exits without saying why, so name the command that failed.
STRICT = """set -e
trap 'echo "[!] Failed: $BASH_COMMAND" >&2' ERR"""
# Test for the backup rather than use cp -n, which exits 1 on macOS when the
# backup already exists, so only the first run would have succeeded.
BACKUP_CONF = """if [ -f /etc/snmp/snmpd.conf ] && [ ! -e /etc/snmp/snmpd.conf.bak ]; then
    sudo cp /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.bak
fi"""

# Subtrees snmpd shouldn't give away, because they say what the machine's user
# is doing rather than what the machine is.
EXCLUDED_SUBTREES = (
    ("1.3.6.1.2.1.25.4", "hrSWRunTable: processes and their command lines"),
    ("1.3.6.1.2.1.25.5", "hrSWRunPerfTable: each process's CPU and memory"),
    ("1.3.6.1.2.1.25.3.8", "hrFSTable: mount points, such as mounted disk images"),
    ("1.3.6.1.2.1.25.2.3.1.3", "hrStorageDescr: the mount points again"),
)
VIEW = "netrecon"

# macOS's snmpd is built without VACM, so it ignores view, rouser and access
# lines and lets any USM user read everything. Leave out the MIB modules that
# serve those subtrees instead. hr_storage goes whole, as a module can't lose
# one column; UCD's memTotalReal still gives the RAM size.
MACOS_EXCLUDED_MODULES = ("hrSWRunTable", "swrun", "hrSWRunPerfTable", "hr_filesys", "hr_storage")
# /System is read-only, so run snmpd from a daemon of our own instead of
# Apple's, which has no way to pass it options.
MACOS_SYSTEM_DAEMON = "org.net-snmp.snmpd"
MACOS_DAEMON = "netrecon.snmpd"
MACOS_PLIST = f"/Library/LaunchDaemons/{MACOS_DAEMON}.plist"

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


# Over stdin, so the passphrases stay out of both machines' process lists.
UPLOAD_SECRETS = 'umask 077 && f=$(mktemp) && cat > "$f" && echo "$f"'


def upload_secrets(target: str, content: str, run: Run) -> str:
    """Copy ``content`` to a private temporary file on the target, and return its path."""
    result = run(["ssh", target, UPLOAD_SECRETS], input=content, capture_output=True, text=True, check=True)
    path = result.stdout.strip()
    if not path.startswith("/"):
        raise RuntimeError("couldn't create a temporary file on the target")
    return path


def create_user_line(user: str, auth_pass: str, priv_pass: str) -> str:
    """The persistent snmpd.conf line that snmpd turns into a usmUser on start."""
    return f'createUser {user} SHA "{auth_pass}" AES "{priv_pass}"\n'


def delete_user_sed(user: str) -> str:
    """A sed script that deletes the user's lines from the persistent snmpd.conf, and no one else's."""
    # USER_PATTERN leaves '.' as the only character special to sed.
    name = user.replace(".", "\\.")
    return shlex.quote(f'/^createUser {name} /d; /^usmUser .* "{name}"/d')


def secrets_prelude(secrets: str) -> str:
    """Remove the uploaded secrets file however the script ends."""
    return f"SECRETS={shlex.quote(secrets)}\ntrap 'rm -f \"$SECRETS\"' EXIT"


def persistent_user(conf: str, user: str, sed_in_place: str) -> str:
    """Replace the user's line in snmpd's persistent file, which is made private before the secret goes in."""
    return "\n".join(
        (
            f"sudo touch {conf}",
            f"sudo chmod 600 {conf}",
            f"sudo {sed_in_place} {delete_user_sed(user)} {conf}",
            f'sudo tee -a {conf} >/dev/null < "$SECRETS"',
        )
    )


def view_lines() -> str:
    """snmpd.conf lines for a view of everything but EXCLUDED_SUBTREES."""
    lines = [f"view {VIEW} included .1"]
    # snmpd.conf has no trailing comments: the text would be read as a mask.
    for oid, why in EXCLUDED_SUBTREES:
        lines += [f"# {why}", f"view {VIEW} excluded .{oid}"]
    return "\n".join(lines)


def macos_plist() -> str:
    arguments = ["snmpd", "-f", "-I", "-" + ",".join(MACOS_EXCLUDED_MODULES)]
    strings = "\n".join(f"        <string>{argument}</string>" for argument in arguments)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{MACOS_DAEMON}</string>
    <key>Program</key>
    <string>/usr/sbin/snmpd</string>
    <key>ProgramArguments</key>
    <array>
{strings}
    </array>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Background</string>
</dict>
</plist>"""


def build_macos_script(user: str, secrets: str) -> str:
    return f"""
{STRICT}
{secrets_prelude(secrets)}
echo "[*] Stopping snmpd..."
sudo launchctl bootout system/{MACOS_SYSTEM_DAEMON} 2>/dev/null || true
sudo launchctl disable system/{MACOS_SYSTEM_DAEMON}
sudo launchctl bootout system/{MACOS_DAEMON} 2>/dev/null || true

echo "[*] Configuring SNMPv3 user '{user}'..."
sudo mkdir -p /var/db/net-snmp /etc/snmp
{persistent_user("/var/db/net-snmp/snmpd.conf", user, "sed -i ''")}

{BACKUP_CONF}
# Ignored by this snmpd, but needed if it ever gains VACM.
printf "rouser {user} priv\\n" | sudo tee /etc/snmp/snmpd.conf >/dev/null
sudo chmod 600 /etc/snmp/snmpd.conf

echo "[*] Installing {MACOS_PLIST}, without {", ".join(MACOS_EXCLUDED_MODULES)}..."
cat << 'EOF' | sudo tee {MACOS_PLIST} >/dev/null
{macos_plist()}
EOF
sudo chown root:wheel {MACOS_PLIST}
sudo chmod 644 {MACOS_PLIST}

echo "[*] Starting snmpd..."
sudo launchctl enable system/{MACOS_DAEMON}
sudo launchctl bootstrap system {MACOS_PLIST}
echo "[+] macOS SNMPv3 configuration complete."
"""


def build_ubuntu_script(user: str, secrets: str) -> str:
    return f"""
{STRICT}
{secrets_prelude(secrets)}
if ! command -v snmpd >/dev/null 2>&1; then
    echo "[*] Installing snmpd..."
    sudo apt-get update -qq && sudo apt-get install -y -qq snmpd snmp
fi

echo "[*] Stopping snmpd..."
sudo systemctl stop snmpd || true

echo "[*] Configuring SNMPv3 user '{user}'..."
sudo mkdir -p /var/lib/snmp /etc/snmp
{persistent_user("/var/lib/snmp/snmpd.conf", user, "sed -i")}

{BACKUP_CONF}
cat << 'EOF' | sudo tee /etc/snmp/snmpd.conf >/dev/null
agentaddress  udp:161,udp6:161
{view_lines()}
rouser {user} priv -V {VIEW}
EOF
sudo chmod 600 /etc/snmp/snmpd.conf

echo "[*] Enabling and starting snmpd..."
sudo systemctl enable --now snmpd
echo "[+] Ubuntu SNMPv3 configuration complete."
"""


def user_problem(user: str) -> str | None:
    """Why the user name can't go into snmpd.conf, or None if it can."""
    if not USER_PATTERN.fullmatch(user):
        return "may only contain letters, digits, '_', '.' and '-'"
    return None


def passphrase_problem(passphrase: str) -> str | None:
    """Why the passphrase can't be used, or None if it can."""
    # RFC 3414 11.2.
    if len(passphrase) < MIN_PASSPHRASE:
        return f"must be at least {MIN_PASSPHRASE} characters"
    if FORBIDDEN_IN_PASSPHRASE.intersection(passphrase):
        return "may not contain double quotes, backslashes or line breaks"
    if passphrase != passphrase.strip():
        return "may not start or end with whitespace"
    return None


def validate(user: str, auth_pass: str, priv_pass: str) -> str | None:
    """Return why the arguments can't go into snmpd.conf, or None if they can."""
    if problem := user_problem(user):
        return f"the user name {problem}"
    for name, passphrase in (("authentication", auth_pass), ("privacy", priv_pass)):
        if problem := passphrase_problem(passphrase):
            return f"the {name} passphrase {problem}"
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
        secrets = upload_secrets(args.target, create_user_line(args.user, args.authpass, args.privpass), run)
        build = build_macos_script if os_type == "macos" else build_ubuntu_script
        remote_script = build(args.user, secrets)
        # -t gives sudo a terminal to ask for a password on.
        run(["ssh", "-t", args.target, f"bash -c {shlex.quote(remote_script)}"], text=True, check=True)
    except subprocess.CalledProcessError as e:
        print(f"{PROG}: SSH command failed with exit code {e.returncode}", file=sys.stderr)
        return 1
    except RuntimeError as e:
        print(f"{PROG}: {e}", file=sys.stderr)
        return 1
    return 0
