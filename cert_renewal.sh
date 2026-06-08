#!/usr/bin/env python3
from __future__ import annotations
 
import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Optional, Tuple, List
 
import requests
 
SCRIPT_PATH = Path(__file__).resolve()
SCRIPT_DIR = Path(__file__).resolve().parent

TIPCTL_BIN = "Path.home()/.config/composer/vendor/transip/tipctl/bin/tipctl"

REMOTE_USER = "you_need_to_set_remote_user"

CERTBOT_CMD = "/snap/bin/certbot"
CERTBOT_ARGS = (
    "--config-dir Path.home()/.certbot/configdir/ "
    "--work-dir Path.home()/.certbot/workdir/ "
    "--logs-dir Path.home()/.certbot/var/log/"
)
 
# ---------------------------------------------------------------------------
# Secrets / configuration
#
# The Telegram token and chat id are NOT hardcoded. They are read from, in
# order of precedence:
#   1. Environment variables TELEGRAM_TOKEN / TELEGRAM_CHAT_ID
#   2. A JSON file next to this script: telegram_secrets.json
#         { "telegram_token": "...", "telegram_chat_id": "..." }
#
# IMPORTANT: the previously hardcoded token was exposed and MUST be rotated
# via @BotFather. Put the new token in telegram_secrets.json (chmod 0600) or
# the environment, never in this script. Add telegram_secrets.json to
# .gitignore if this directory is a git repo.
# ---------------------------------------------------------------------------
CONFIG_PATH = Path(
    os.environ.get(
        "CERT_DEPLOY_CONFIG",
        str(SCRIPT_DIR / "telegram_secrets.json"),
    )
)
 
TELEGRAM_TOKEN: Optional[str] = None
TELEGRAM_CHATID: Optional[str] = None
 
 
def load_secrets() -> None:
    """Populate TELEGRAM_TOKEN / TELEGRAM_CHATID from env or config file."""
    global TELEGRAM_TOKEN, TELEGRAM_CHATID
 
    token = os.environ.get("TELEGRAM_TOKEN")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID")
 
    if (not token or not chat_id) and CONFIG_PATH.exists():
        try:
            with open(CONFIG_PATH, "r") as fh:
                cfg = json.load(fh)
            token = token or cfg.get("telegram_token")
            chat_id = chat_id or cfg.get("telegram_chat_id")
        except (OSError, json.JSONDecodeError) as exc:
            print(f"warning: could not read config {CONFIG_PATH}: {exc}", file=sys.stderr)
 
    TELEGRAM_TOKEN = token
    TELEGRAM_CHATID = chat_id
 
 
# Load secrets at import time so the hook subprocess invocations (which import
# this module fresh) also have them available.
load_secrets()
 
MINIMUM_DAYS_LEFT = 20
RUN_DATE = datetime.now().strftime("%Y-%m-%d")
# Used for backup directory names; includes time to avoid same-day collisions.
RUN_STAMP = datetime.now().strftime("%Y-%m-%d_%H%M%S")
 
# Public-suffix labels that are themselves two labels long. Used so that a
# domain like example.co.uk resolves to main_domain "example.co.uk" rather
# than the naive "co.uk". This is a small pragmatic set, NOT the full Public
# Suffix List. Add entries here if you start using such TLDs, or override per
# run with --main-domain / the CERT_MAIN_DOMAIN env var.
MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "me.uk", "gov.uk", "ac.uk",
    "co.nz", "org.nz",
    "com.au", "net.au", "org.au",
    "co.za",
    "com.br",
}
 
RE_VALID_DAYS = re.compile(r"\(VALID:\s*(\d+)\s+days\)", re.IGNORECASE)
RE_FULLCHAIN = re.compile(r"^\s*Certificate Path:\s*(.+)\s*$", re.IGNORECASE)
RE_PRIVKEY = re.compile(r"^\s*Private Key Path:\s*(.+)\s*$", re.IGNORECASE)
 
FULLCHAIN_PATH: Optional[str] = None
PRIVKEY_PATH: Optional[str] = None
CERT_PATH: Optional[str] = None
CHAIN_PATH: Optional[str] = None
VALID_DAYS: Optional[int] = None
 
# Authoritative TransIP nameserver used to verify DNS propagation directly,
# bypassing any local resolver cache (including negative caches).
TRANSIP_AUTH_NS = "ns0.transip.net"
 
REMOTE_INSTALL_SCRIPT = "Path.home()/install-cert"
REMOTE_UPLOAD_DIR = "Path.home()/cert-upload"
 
# pfSense is FreeBSD: no sudo, and bash lives under /usr/local/bin which is not
# on the PATH of a non-interactive ssh command session. We therefore invoke the
# installer with an explicit bash path and without sudo (the pfSense import
# helper runs fine as the ruben user).
REMOTE_BASH_PFSENSE = "/usr/local/bin/bash"
 
REMOTE_INSTALLER_BASH = r"""#!/usr/bin/env bash
set -euo pipefail
 
CERT_NAME="$1"
SERVICE="$2"
 
SRC="Path.home()/cert-upload"
DST="/etc/ssl"
 
# Absolute path to the pfSense import helper on the pfSense box.
PFSENSE_IMPORT_SCRIPT="Path.home()/pfsense-import-certificate.php"
 
# Plex PKCS#12 export settings.
PLEX_P12="/var/lib/plexmediaserver/plex_certificate.pfx"
PLEX_P12_PASS="change_this"
 
# GitLab SSL directory.
GITLAB_SSL_DIR="/etc/gitlab/ssl"
 
FULLCHAIN_SRC="${SRC}/${CERT_NAME}_fullchain.pem"
CERT_SRC="${SRC}/${CERT_NAME}_cert.pem"
CHAIN_SRC="${SRC}/${CERT_NAME}_chain.pem"
PRIVKEY_SRC="${SRC}/${CERT_NAME}_privkey.pem"
 
case "$SERVICE" in
 
  nginx|apache2|haproxy)
 
    install -o root -g root -m 0644 "$FULLCHAIN_SRC" "$DST/${CERT_NAME}_fullchain.pem"
    install -o root -g root -m 0644 "$CERT_SRC"      "$DST/${CERT_NAME}_cert.pem"
    install -o root -g root -m 0644 "$CHAIN_SRC"     "$DST/${CERT_NAME}_chain.pem"
    install -o root -g root -m 0600 "$PRIVKEY_SRC"   "$DST/${CERT_NAME}_privkey.pem"
 
    systemctl reload "$SERVICE"
    ;;
 
  gitlab)
 
    # GitLab reads its certs from /etc/gitlab/ssl (paths referenced in
    # gitlab.rb). reconfigure re-runs Chef, then a full restart bounces the
    # stack so the new certs are picked up.
    install -o root -g root -m 0644 "$FULLCHAIN_SRC" "$GITLAB_SSL_DIR/${CERT_NAME}_fullchain.pem"
    install -o root -g root -m 0644 "$CERT_SRC"      "$GITLAB_SSL_DIR/${CERT_NAME}_cert.pem"
    install -o root -g root -m 0600 "$PRIVKEY_SRC"   "$GITLAB_SSL_DIR/${CERT_NAME}_privkey.pem"
 
    gitlab-ctl reconfigure
    gitlab-ctl restart
    ;;
 
  plex)
 
    # Plex wants a PKCS#12 bundle (leaf cert + key + chain). The installer is
    # already run as root via sudo, so no inner sudo is needed here.
    openssl pkcs12 -export \
      -out "$PLEX_P12" \
      -in "$CERT_SRC" \
      -inkey "$PRIVKEY_SRC" \
      -certfile "$CHAIN_SRC" \
      -passout "pass:${PLEX_P12_PASS}" \
      -certpbe AES-256-CBC -keypbe AES-256-CBC -macalg SHA256
 
    chown plex:plex "$PLEX_P12"
    chmod 0640 "$PLEX_P12"
 
    systemctl restart plexmediaserver.service
    ;;
 
  pfsense)
 
    # pfSense expects the leaf certificate only (not the full chain) plus the
    # private key, in the order: <cert.crt> <privkey.pem>.
    TMPDIR="/tmp/${CERT_NAME}"
    mkdir -p "$TMPDIR"
 
    install -m 0644 "$CERT_SRC"    "$TMPDIR/domain.crt"
    install -m 0600 "$PRIVKEY_SRC" "$TMPDIR/domainkey.pem"
 
    /usr/local/bin/php "$PFSENSE_IMPORT_SCRIPT" \
      "$TMPDIR/domain.crt" \
      "$TMPDIR/domainkey.pem"
 
    rm -rf "$TMPDIR"
    ;;
 
  *)
 
    echo "Unsupported service: $SERVICE" >&2
    exit 1
    ;;
 
esac
"""
 
 
def send_telegram_message(message: str, chat_id: Optional[str] = None) -> bool:
    if not TELEGRAM_TOKEN or not TELEGRAM_CHATID:
        return False
 
    target_chat = chat_id or TELEGRAM_CHATID
 
    url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
 
    payload = {
        "chat_id": target_chat,
        "text": message,
        "parse_mode": "Markdown",
        "disable_web_page_preview": True,
    }
 
    try:
        response = requests.post(url, json=payload, timeout=10)
        return response.status_code == 200
    except Exception:
        return False
 
 
def preflight_checks() -> bool:
    """Verify external dependencies are present before doing any work.
 
    Runs for every invocation, including the --authhook / --cleanuphook
    subprocess calls. The PHP check uses shutil.which (PATH lookup) on purpose:
    tipctl's shebang is '#!/usr/bin/env php', which resolves php through PATH,
    so a php binary that exists but is not on PATH would still fail to run.
    """
    if not Path(TIPCTL_BIN).exists():
        msg = f"tipctl not found at {TIPCTL_BIN}"
        print(f"error: {msg}", file=sys.stderr)
        send_telegram_message(f"Preflight failed: {msg}")
        return False
 
    if not shutil.which("php"):
        # Note whether a php binary exists off-PATH, since that is a common and
        # confusing failure mode (tipctl still cannot start without it on PATH).
        known = next(
            (c for c in ("/usr/bin/php", "/usr/local/bin/php") if Path(c).exists()),
            None,
        )
        msg = (
            "php not found on PATH. tipctl is a PHP program ('#!/usr/bin/env php') "
            "and cannot run without php on PATH. Install it, e.g. "
            "'sudo apt install php-cli php-curl php-mbstring php-xml'."
        )
        if known:
            msg += f" (A php binary exists at {known} but is not on PATH.)"
 
        print(f"error: {msg}", file=sys.stderr)
        send_telegram_message(f"Preflight failed: {msg[:350]}")
        return False
 
    return True
 
 
def sanitize_domain(domain: str) -> str:
    if domain.startswith("*."):
        return "wildcard_" + domain[2:]
    return domain.replace("*", "wildcard_")
 
 
def derive_main_domain(subdomain: str) -> Optional[str]:
    """Return the registrable domain for a (wildcard-stripped) name.
 
    Honours CERT_MAIN_DOMAIN as an explicit override and the small
    MULTI_LABEL_SUFFIXES set; otherwise falls back to the last two labels.
    """
    override = os.environ.get("CERT_MAIN_DOMAIN", "").strip().lower()
    if override:
        return override
 
    labels = subdomain.split(".")
    if len(labels) < 2:
        return None
 
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
 
    return last_two
 
 
def _extract_valid_days(output: str) -> Optional[int]:
    match = RE_VALID_DAYS.search(output)
    if not match:
        return None
 
    try:
        return int(match.group(1))
    except ValueError:
        return None
 
 
def _extract_paths(output: str) -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
    fullchain = None
    privkey = None
    cert_path = None
    chain_path = None
 
    for line in output.splitlines():
        if match := RE_FULLCHAIN.match(line):
            fullchain = match.group(1).strip()
        elif match := RE_PRIVKEY.match(line):
            privkey = match.group(1).strip()
 
    if fullchain:
        path = Path(fullchain)
        cert_path = str(path.with_name("cert.pem"))
        chain_path = str(path.with_name("chain.pem"))
 
    return fullchain, privkey, cert_path, chain_path
 
 
def is_cert_due(domain: str, threshold_days: int) -> bool:
    global FULLCHAIN_PATH, PRIVKEY_PATH, CERT_PATH, CHAIN_PATH, VALID_DAYS
 
    # Query by the EXACT lineage name (the same value certonly uses via
    # --cert-name), NOT by -d <domain>. Filtering by domain is ambiguous when
    # two certbot lineages share an identifier (e.g. a stale default-named
    # 'sub.domain.com' lineage alongside 'wildcard_sub.domain.com'): certbot
    # lists both and the first '(VALID: N days)' encountered wins, which can
    # falsely report the cert as due. Pinning to --cert-name reads the same
    # lineage that would actually be renewed.
    cert_name = sanitize_domain(domain)
 
    cmd = shlex.split(f"{CERTBOT_CMD} {CERTBOT_ARGS} certificates --cert-name {cert_name}")
 
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
 
    output = proc.stdout or ""
 
    if "Found the following matching certs:" not in output:
        FULLCHAIN_PATH = None
        PRIVKEY_PATH = None
        CERT_PATH = None
        CHAIN_PATH = None
        VALID_DAYS = None
        return False
 
    VALID_DAYS = _extract_valid_days(output)
    FULLCHAIN_PATH, PRIVKEY_PATH, CERT_PATH, CHAIN_PATH = _extract_paths(output)
 
    if VALID_DAYS is None:
        # Parsing the validity failed even though a cert exists. Surface this
        # loudly rather than silently treating it as "not due".
        send_telegram_message(
            f"Certificate check WARNING for `{cert_name}`: could not parse remaining "
            f"validity from certbot output. Treating as NOT due; please verify."
        )
        print(f"warning: could not parse VALID days for {cert_name}", file=sys.stderr)
        return False
 
    return VALID_DAYS <= threshold_days
 
 
def _resolve_acme_names(cert_domain: str) -> Optional[Tuple[str, str, str, str]]:
    """Return (subdomain, main_domain, acme_fqdn, relative_acme) or None."""
    subdomain = cert_domain
    if subdomain.startswith("*."):
        subdomain = subdomain[2:]
 
    main_domain = derive_main_domain(subdomain)
    if not main_domain:
        return None
 
    acme_fqdn = f"_acme-challenge.{subdomain}"
 
    relative_acme = acme_fqdn
    suffix = "." + main_domain
    if relative_acme.endswith(suffix):
        relative_acme = relative_acme[: -len(suffix)]
 
    return subdomain, main_domain, acme_fqdn, relative_acme
 
 
def auth_hook() -> bool:
    """
    Certbot DNS-01 auth hook using TransIP tipctl.
 
    For domain:
      nonexist.domain.com
 
    It uses:
      main_domain   = domain.com
      acme_fqdn     = _acme-challenge.nonexist.domain.com
      relative_acme = _acme-challenge.nonexist
 
    tipctl needs the relative record name.
    dig needs the full FQDN, queried against the authoritative TransIP NS.
    """
 
    cert_domain = os.environ.get("CERTBOT_DOMAIN", "").strip().lower()
    cert_validation = os.environ.get("CERTBOT_VALIDATION", "").strip()
 
    if not cert_domain or not cert_validation:
        print("auth_hook error: missing CERTBOT_DOMAIN or CERTBOT_VALIDATION")
        send_telegram_message(
            "Certbot auth-hook failed: missing CERTBOT_DOMAIN or CERTBOT_VALIDATION."
        )
        return False
 
    resolved = _resolve_acme_names(cert_domain)
    if resolved is None:
        print(f"auth_hook error: invalid domain: {cert_domain}")
        send_telegram_message(
            f"Certbot auth-hook failed: invalid domain `{cert_domain}`."
        )
        return False
 
    subdomain, main_domain, acme_fqdn, relative_acme = resolved
 
    debug_message = (
        "DNS auth-hook debug\n"
        f"cert_domain: {cert_domain}\n"
        f"subdomain: {subdomain}\n"
        f"main_domain: {main_domain}\n"
        f"acme_fqdn: {acme_fqdn}\n"
        f"relative_acme: {relative_acme}"
    )
 
    print(debug_message)
    send_telegram_message(f"```{debug_message}```")
 
    # Read current zone.
    zone_proc = subprocess.run(
        [TIPCTL_BIN, "domain:dns:getzonefile", main_domain],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
 
    zone_txt = zone_proc.stdout or ""
 
    if zone_proc.returncode != 0:
        print(zone_txt)
        send_telegram_message(
            f"Certbot auth-hook failed: could not read TransIP zone.\n"
            f"Domain: `{main_domain}`\n"
            f"Output:\n```{zone_txt[-3500:]}```"
        )
        return False
 
    pattern = re.compile(
        r"(?im)^\s*"
        + re.escape(relative_acme)
        + r"\.?\s+(\d+\s+)?TXT\s+"
    )
 
    exists = bool(pattern.search(zone_txt))
 
    if exists:
        cmd = [
            TIPCTL_BIN,
            "domain:dns:updatednsentry",
            main_domain,
            relative_acme,
            "60",
            "TXT",
            cert_validation,
        ]
    else:
        cmd = [
            TIPCTL_BIN,
            "domain:dns:adddnsentry",
            main_domain,
            relative_acme,
            "60",
            "TXT",
            cert_validation,
        ]
 
    print("Running tipctl command:", " ".join(cmd[:-1]), "[validation-hidden]")
 
    result = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
 
    tipctl_output = result.stdout or ""
 
    if result.returncode != 0:
        print(tipctl_output)
        send_telegram_message(
            f"Certbot auth-hook failed for `{cert_domain}`.\n"
            f"Record: `{relative_acme}`\n"
            f"Output:\n```{tipctl_output[-3500:]}```"
        )
        return False
 
    send_telegram_message(
        f"Certbot auth-hook updated TXT record.\n"
        f"Domain: `{cert_domain}`\n"
        f"Record: `{relative_acme}`\n"
        f"Waiting for DNS propagation on:\n"
        f"`{acme_fqdn}`"
    )
 
    # Wait for DNS propagation, querying the authoritative TransIP NS directly
    # so a local resolver cache cannot give us a stale (or negative) answer.
    timeout = 180
    interval = 10
    start = time.time()
 
    while time.time() - start < timeout:
        dig_proc = subprocess.run(
            ["dig", "+short", f"@{TRANSIP_AUTH_NS}", acme_fqdn, "TXT"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
 
        dig_output = (dig_proc.stdout or "").strip()
 
        debug_poll = (
            f"Checking DNS TXT: {acme_fqdn} @ {TRANSIP_AUTH_NS}\n"
            f"dig output: {dig_output or '(empty)'}"
        )
 
        print(debug_poll)
 
        if cert_validation in dig_output:
            send_telegram_message(
                f"DNS propagation OK.\n"
                f"Record: `{acme_fqdn}`"
            )
            return True
 
        time.sleep(interval)
 
    send_telegram_message(
        f"DNS propagation timeout.\n"
        f"Record: `{acme_fqdn}`\n"
        f"Expected TXT value was not seen after `{timeout}` seconds."
    )
 
    return False
 
 
def cleanup_hook() -> bool:
    """
    Certbot DNS-01 cleanup hook. Removes the _acme-challenge TXT record that
    auth_hook created, so the zone does not accumulate stale challenge records.
 
    This is best-effort: a failure here is logged and notified but returns
    success, because failing cleanup must not fail an otherwise-good renewal.
 
    NOTE: verify the exact subcommand/argument order on your tipctl version
    with `tipctl domain:dns:deletednsentry -h`. The add/update/delete commands
    share the grammar `<domain> <name> <expire> <type> <content>`.
    """
 
    cert_domain = os.environ.get("CERTBOT_DOMAIN", "").strip().lower()
    cert_validation = os.environ.get("CERTBOT_VALIDATION", "").strip()
 
    if not cert_domain or not cert_validation:
        print("cleanup_hook: missing CERTBOT_DOMAIN or CERTBOT_VALIDATION; skipping")
        return True
 
    resolved = _resolve_acme_names(cert_domain)
    if resolved is None:
        print(f"cleanup_hook: invalid domain {cert_domain}; skipping")
        return True
 
    subdomain, main_domain, acme_fqdn, relative_acme = resolved
 
    cmd = [
        TIPCTL_BIN,
        "domain:dns:deletednsentry",
        main_domain,
        relative_acme,
        "60",
        "TXT",
        cert_validation,
    ]
 
    print("Running tipctl cleanup:", " ".join(cmd[:-1]), "[validation-hidden]")
 
    result = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
 
    output = result.stdout or ""
 
    if result.returncode != 0:
        print(output)
        send_telegram_message(
            f"Certbot cleanup-hook could not delete TXT record (non-fatal).\n"
            f"Domain: `{cert_domain}`\n"
            f"Record: `{relative_acme}`\n"
            f"Output:\n```{output[-3500:]}```"
        )
    else:
        send_telegram_message(
            f"Certbot cleanup-hook removed TXT record.\n"
            f"Domain: `{cert_domain}`\n"
            f"Record: `{relative_acme}`"
        )
 
    return True
 
 
def post_hook(domain: Optional[str] = None) -> bool:
    global FULLCHAIN_PATH, PRIVKEY_PATH, CERT_PATH, CHAIN_PATH
 
    if domain is None:
        domain = os.environ.get("CERTBOT_DOMAIN", "").strip()
 
    if not domain:
        send_telegram_message("Certbot post-hook failed: missing domain.")
        return False
 
    # Pin to the exact lineage name (same ambiguity fix as is_cert_due): with
    # -d <domain> a second lineage sharing the identifier could make
    # _extract_paths() pick the WRONG cert's files to copy/deploy.
    cert_name = sanitize_domain(domain)
 
    cmd = shlex.split(f"{CERTBOT_CMD} {CERTBOT_ARGS} certificates --cert-name {cert_name}")
 
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
 
    output = proc.stdout or ""
 
    FULLCHAIN_PATH, PRIVKEY_PATH, CERT_PATH, CHAIN_PATH = _extract_paths(output)
 
    if not FULLCHAIN_PATH or not PRIVKEY_PATH:
        send_telegram_message(f"Certbot post-hook failed for `{domain}`: certificate paths not found.")
        return False
 
    certs_dir = SCRIPT_DIR / "certs"
    certs_dir.mkdir(exist_ok=True)
 
    target_name = sanitize_domain(domain)
    target_dir = certs_dir / target_name
 
    if target_dir.exists():
        # Use a full timestamp so re-running the same day does not collide.
        backup_dir = certs_dir / f"{target_name}-{RUN_STAMP}"
        target_dir.rename(backup_dir)
 
    target_dir.mkdir(parents=True, exist_ok=True)
 
    copied_files = []
 
    for src in [FULLCHAIN_PATH, PRIVKEY_PATH, CERT_PATH, CHAIN_PATH]:
        if src and Path(src).exists():
            destination = target_dir / Path(src).name
            shutil.copy2(src, destination)
            copied_files.append(str(destination))
 
    state = {
        "run_date": RUN_DATE,
        "domain": domain,
        "target_dir": str(target_dir),
        "fullchain_path": FULLCHAIN_PATH,
        "cert_path": CERT_PATH,
        "chain_path": CHAIN_PATH,
        "privkey_path": PRIVKEY_PATH,
    }
 
    json_path = SCRIPT_DIR / f"{sanitize_domain(domain)}.cert_state.json"
 
    with open(json_path, "w") as fh:
        json.dump(state, fh, indent=2)
 
    send_telegram_message(
        f"Certbot post-hook OK for `{domain}`.\n"
        f"Copied files to:\n`{target_dir}`\n"
        f"Files copied: `{len(copied_files)}`"
    )
 
    return True
 
 
def parse_host_file(path: Path, wanted_service: Optional[str]) -> List[dict]:
    hosts = []
 
    with open(path, "r") as fh:
        for line in fh:
            line = line.strip()
 
            if not line or line.startswith("#"):
                continue
 
            parts = line.split()
 
            if len(parts) != 3:
                raise ValueError(f"Invalid host line: {line}")
 
            name, ip, service = parts
 
            if wanted_service and service != wanted_service:
                continue
 
            hosts.append(
                {
                    "name": name,
                    "ip": ip,
                    "service": service,
                }
            )
 
    return hosts
 
 
def run_cmd(cmd: list[str], input_text: Optional[str] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        input=input_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
 
 
def deploy_remote_installer(host: str, user: str = REMOTE_USER) -> bool:
    remote = f"{user}@{host}"
 
    cmd = [
        "ssh",
        remote,
        (
            f"cat > {shlex.quote(REMOTE_INSTALL_SCRIPT)} && "
            f"chmod 0755 {shlex.quote(REMOTE_INSTALL_SCRIPT)}"
        ),
    ]
 
    result = run_cmd(cmd, input_text=REMOTE_INSTALLER_BASH)
 
    if result.returncode != 0:
        send_telegram_message(
            f"Deploy failed: could not install remote helper.\n"
            f"Host: `{host}`\n"
            f"Output:\n```{result.stdout[-3500:]}```"
        )
        return False
 
    return True
 
 
def remote_user_for(service: Optional[str]) -> str:
    # pfSense config persistence (write_config) is a root operation, so the
    # whole pfSense deploy leg runs as root. Other hosts use the normal user.
    return "root" if service == "pfsense" else REMOTE_USER
 
 
def build_remote_install_cmd(service: str, cert_name: str) -> str:
    """Build the remote command that runs the installer.
 
    pfSense (FreeBSD) has no sudo and keeps bash under /usr/local/bin (not on a
    non-interactive ssh PATH), so it is invoked with an explicit bash path and
    no sudo. Linux services keep sudo and rely on the installer's shebang.
    """
    script = shlex.quote(REMOTE_INSTALL_SCRIPT)
    name = shlex.quote(cert_name)
    svc = shlex.quote(service)
 
    if service == "pfsense":
        return f"{shlex.quote(REMOTE_BASH_PFSENSE)} {script} {name} {svc}"
 
    return f"sudo {script} {name} {svc}"
 
 
def deploy_certificates(domain: str, host: str, service: Optional[str]) -> bool:
    if not service:
        print("error: service is required for deploy", file=sys.stderr)
        return False
 
    cert_name = sanitize_domain(domain)
    local_cert_dir = SCRIPT_DIR / "certs" / cert_name
 
    required_files = {
        "fullchain.pem": f"{cert_name}_fullchain.pem",
        "cert.pem": f"{cert_name}_cert.pem",
        "chain.pem": f"{cert_name}_chain.pem",
        "privkey.pem": f"{cert_name}_privkey.pem",
    }
 
    if not local_cert_dir.exists():
        send_telegram_message(
            f"Deploy failed: local cert directory does not exist.\n"
            f"Domain: `{domain}`\n"
            f"Path: `{local_cert_dir}`"
        )
        return False
 
    staging_dir = SCRIPT_DIR / ".deploy-staging" / cert_name
 
    if staging_dir.exists():
        shutil.rmtree(staging_dir)
 
    staging_dir.mkdir(parents=True, exist_ok=True)
 
    for src_name, dst_name in required_files.items():
        src = local_cert_dir / src_name
        dst = staging_dir / dst_name
 
        if not src.exists():
            send_telegram_message(
                f"Deploy failed: missing local cert file.\n"
                f"Domain: `{domain}`\n"
                f"Missing: `{src}`"
            )
            return False
 
        shutil.copy2(src, dst)
 
    ssh_user = remote_user_for(service)
    remote = f"{ssh_user}@{host}"
 
    if not deploy_remote_installer(host, ssh_user):
        return False
 
    mkdir_result = run_cmd(
        [
            "ssh",
            remote,
            f"mkdir -p {shlex.quote(REMOTE_UPLOAD_DIR)}",
        ]
    )
 
    if mkdir_result.returncode != 0:
        send_telegram_message(
            f"Deploy failed: could not create remote upload directory.\n"
            f"Host: `{host}`\n"
            f"Output:\n```{mkdir_result.stdout[-3500:]}```"
        )
        return False
 
    rsync_result = run_cmd(
        [
            "rsync",
            "-av",
            "--delete",
            f"{staging_dir}/",
            f"{remote}:{REMOTE_UPLOAD_DIR}/",
        ]
    )
 
    if rsync_result.returncode != 0:
        send_telegram_message(
            f"Deploy failed: rsync failed.\n"
            f"Host: `{host}`\n"
            f"Output:\n```{rsync_result.stdout[-3500:]}```"
        )
        return False
 
    install_result = run_cmd(
        [
            "ssh",
            remote,
            build_remote_install_cmd(service, cert_name),
        ]
    )
 
    if install_result.returncode != 0:
        send_telegram_message(
            f"Deploy failed: remote install/reload failed.\n"
            f"Domain: `{domain}`\n"
            f"Host: `{host}`\n"
            f"Service: `{service}`\n"
            f"Output:\n```{install_result.stdout[-3500:]}```"
        )
        return False
 
    send_telegram_message(
        f"Certificate deploy OK.\n"
        f"Domain: `{domain}`\n"
        f"Cert name: `{cert_name}`\n"
        f"Host: `{host}`\n"
        f"Service: `{service}`"
    )
 
    return True
 
 
def deploy_mode(domain: str, host_arg: str, service: Optional[str]) -> int:
    host_path = Path(host_arg)
 
    if host_path.exists() and host_path.is_file():
        hosts = parse_host_file(host_path, service)
 
        if not hosts:
            send_telegram_message(
                f"Certificate deploy skipped for `{domain}`: no matching hosts found."
            )
            print("No matching hosts found.")
            return 1
 
        failed = False
 
        for entry in hosts:
            ok = deploy_certificates(
                domain=domain,
                host=entry["ip"],
                service=entry["service"],
            )
 
            if not ok:
                failed = True
 
        return 1 if failed else 0
 
    if not service:
        print("error: --service is required when --host is a single host/IP", file=sys.stderr)
        return 2
 
    return 0 if deploy_certificates(domain, host_arg, service) else 1
 
 
def renew_or_acquire_certificate(domain: str) -> bool:
    cert_name = sanitize_domain(domain)
 
    auth_hook_cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(SCRIPT_PATH))} --authhook"
    cleanup_hook_cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(SCRIPT_PATH))} --cleanuphook"
 
    cmd = [
        CERTBOT_CMD,
        *shlex.split(CERTBOT_ARGS),
        "-n",
        "--keep",
        "--cert-name",
        cert_name,
        "--key-type",
        "ecdsa",
        "-d",
        domain,
        "--manual",
        "--preferred-challenges",
        "dns",
        "certonly",
        "--manual-auth-hook",
        auth_hook_cmd,
        "--manual-cleanup-hook",
        cleanup_hook_cmd,
    ]
 
    send_telegram_message(
        f"Starting certbot renewal/acquire.\n"
        f"Domain: `{domain}`"
    )
 
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
 
    output = proc.stdout or ""
 
    if proc.returncode != 0:
        send_telegram_message(
            f"Certbot renewal/acquire failed.\n"
            f"Domain: `{domain}`\n"
            f"Exit code: `{proc.returncode}`\n"
            f"Output:\n```{output[-3500:]}```"
        )
        print(output)
        return False
 
    send_telegram_message(
        f"Certbot renewal/acquire succeeded.\n"
        f"Domain: `{domain}`\n"
        f"Running post-hook."
    )
 
    print(output)
 
    return post_hook(domain)
 
 
def main() -> int:
    parser = argparse.ArgumentParser(
        description="Manage certbot certificates and deployment."
    )
 
    parser.add_argument("--domain", help="Domain, for example *.sub.domain.com")
    parser.add_argument("--threshold", type=int, default=MINIMUM_DAYS_LEFT)
    parser.add_argument(
        "--main-domain",
        help="Override the registrable zone (e.g. example.co.uk). "
        "Also exported as CERT_MAIN_DOMAIN so the DNS hooks use it.",
    )
 
    parser.add_argument("--test-renewal", action="store_true")
    parser.add_argument("--renew-cert", action="store_true")
    parser.add_argument("--deploy", action="store_true")
    parser.add_argument("--host", help="Host/IP or path to host file")
    parser.add_argument("--service", help="Service name, for example nginx")
 
    parser.add_argument("--authhook", action="store_true")
    parser.add_argument("--cleanuphook", action="store_true")
    parser.add_argument("--posthook", action="store_true")
 
    args = parser.parse_args()
 
    # Verify external dependencies (tipctl + php on PATH) before doing anything,
    # including for the --authhook / --cleanuphook subprocess invocations.
    if not preflight_checks():
        return 3
 
    # Propagate an explicit zone override into the environment so the hook
    # subprocess invocations (which only receive CERTBOT_* from certbot) can
    # see it too.
    if args.main_domain:
        os.environ["CERT_MAIN_DOMAIN"] = args.main_domain.strip().lower()
 
    if args.authhook:
        return 0 if auth_hook() else 1
 
    if args.cleanuphook:
        return 0 if cleanup_hook() else 1
 
    if args.posthook:
        return 0 if post_hook() else 1
 
    if not args.domain:
        print("error: --domain is required", file=sys.stderr)
        return 2
 
    if args.test_renewal:
        due = is_cert_due(args.domain, args.threshold)
 
        status = "Certificate due for renewal" if due else "Certificate not due for renewal"
 
        print(f"Domain: {args.domain}")
        print(f"Valid days: {VALID_DAYS if VALID_DAYS is not None else 'unknown'}")
        print(status)
 
        send_telegram_message(
            f"Certificate renewal check\n"
            f"Domain: `{args.domain}`\n"
            f"Valid days: `{VALID_DAYS if VALID_DAYS is not None else 'unknown'}`\n"
            f"Status: `{status}`"
        )
 
        return 0
 
    # Renew first if requested, but only when the cert is actually within the
    # threshold. If it is not due, skip BOTH renew and deploy and exit 0.
    # Standalone --deploy (without --renew-cert) is intentionally NOT gated, so
    # it can still push the existing cert to a host on demand.
    if args.renew_cert:
        if not is_cert_due(args.domain, args.threshold):
            print(f"Domain: {args.domain}")
            print(f"Valid days: {VALID_DAYS if VALID_DAYS is not None else 'unknown'}")
            print("Certificate not due for renewal; skipping renew and deploy.")
 
            send_telegram_message(
                f"Certificate not due for renewal, skipping renew and deploy.\n"
                f"Domain: `{args.domain}`\n"
                f"Valid days: `{VALID_DAYS if VALID_DAYS is not None else 'unknown'}`\n"
                f"Threshold: `{args.threshold}` days"
            )
 
            return 0
 
        if not renew_or_acquire_certificate(args.domain):
            return 1
 
        if not args.deploy:
            return 0
        # fall through to deployment below
 
    if args.deploy:
        if not args.host:
            print("error: --host is required with --deploy", file=sys.stderr)
            return 2
 
        return deploy_mode(args.domain, args.host, args.service)
 
    print("No action selected. Use --test-renewal, --renew-cert, --deploy, "
          "--authhook, --cleanuphook or --posthook.")
    return 2
 
 
if __name__ == "__main__":
    sys.exit(main())

