import base64
import ctypes
import hashlib
import importlib
import io
import json
import math
import mimetypes
import os
import platform
import posixpath
import re
import secrets
import shutil
import site
import socket
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import filejump_manager
import gdrive_manager
import smb_manager

lt = None
LIBTORRENT_AVAILABLE = False
LIBTORRENT_VERSION = None
LIBTORRENT_SOURCE = ""


def _ensure_dist_packages_on_path():
    """
    Ensure pip site-packages come BEFORE Debian/Ubuntu /usr/lib/python3/dist-packages
    so PyPI binary wheel upgrades always take precedence over older apt packages.
    """
    try:
        for sp in reversed(site.getsitepackages()):
            if os.path.isdir(sp):
                if sp in sys.path:
                    sys.path.remove(sp)
                sys.path.insert(0, sp)
    except Exception:
        pass
    for candidate in ("/usr/local/lib/python3/dist-packages", "/usr/lib/python3/dist-packages"):
        if os.path.isdir(candidate) and candidate not in sys.path:
            sys.path.append(candidate)


def _try_import_libtorrent(force_reload: bool = False):
    global lt, LIBTORRENT_AVAILABLE, LIBTORRENT_VERSION, LIBTORRENT_SOURCE
    _ensure_dist_packages_on_path()
    try:
        importlib.invalidate_caches()
        if force_reload and "libtorrent" in sys.modules:
            del sys.modules["libtorrent"]
        mod = importlib.import_module("libtorrent")
        lt = mod
        LIBTORRENT_AVAILABLE = True
        LIBTORRENT_VERSION = str(getattr(mod, "__version__", getattr(mod, "version", "available")) or "available")
        mod_file = str(getattr(mod, "__file__", "") or "")
        if "/site-packages/" in mod_file or "/usr/local/" in mod_file:
            LIBTORRENT_SOURCE = "PyPI wheel"
        elif "/dist-packages/" in mod_file:
            LIBTORRENT_SOURCE = "Debian apt"
        else:
            LIBTORRENT_SOURCE = "system"
        return True
    except Exception:
        lt = None
        LIBTORRENT_AVAILABLE = False
        LIBTORRENT_VERSION = None
        LIBTORRENT_SOURCE = ""
        return False


_try_import_libtorrent()

DATA_DIR = Path(os.environ.get("DATA_DIR", "/app/data"))
TORRENTS_STATE_FILE = DATA_DIR / "torrents_state.json"
TORRENT_SETTINGS_FILE = DATA_DIR / "torrent_settings.json"
TORRENT_WG_FILE = DATA_DIR / "torrent_wireguard.json"
TORRENT_META_DIR = DATA_DIR / "torrent_meta"
SCRATCH_ROOT = Path(os.environ.get("TORRENT_SCRATCH_DIR", "/tmp/sagedrive_torrents"))
WG_LOCAL_SOCKS_PORT = 25344
WG_KERNEL_IFACE = "wg-torrent"
WG_POLICY_TABLE = "51820"
WG_POLICY_PRIO = "100"
WG_POLICY_LOCAL_PRIO = "99"

WG_TCP_FALLBACK_TRACKERS = (
    "http://tracker.opentrackr.org:1337/announce",
    "https://tracker.tamersunion.org:443/announce",
    "http://tracker.openbittorrent.com:80/announce",
    "https://tracker.gbitt.info:443/announce",
    "http://tracker.bt4g.com:2095/announce",
    "https://tracker.lilithraws.org:443/announce",
)

SAMPLE_WG_CONF_TEMPLATE = """[Interface]
PrivateKey = PRIVATEKEY
Address = 10.5.0.2/32
DNS = 103.86.96.100, 103.86.99.100

[Peer]
PublicKey = PUBLICKEY
AllowedIPs = 0.0.0.0/5, 8.0.0.0/7, 10.0.1.0/24, 10.0.2.0/23, 10.0.4.0/22, 10.0.8.0/21, 10.0.16.0/20, 10.0.32.0/19, 10.0.64.0/18, 10.0.128.0/17, 10.1.0.0/16, 10.2.0.0/15, 10.4.0.0/14, 10.8.0.0/13, 10.16.0.0/12, 10.32.0.0/11, 10.64.0.0/10, 10.128.0.0/9, 11.0.0.0/8, 12.0.0.0/6, 16.0.0.0/4, 32.0.0.0/3, 64.0.0.0/2, 128.0.0.0/1
Endpoint = 187.15.155.152:51820
PersistentKeepalive = 25
"""

MAX_TORRENT_FILE_BYTES = 15 * 1024 * 1024  # 15 MiB cap for .torrent metadata uploads
DEFAULT_SETTINGS = {
    "listen_port": 51413,             # High unassigned port (avoids ISP/swarm throttling on 6881)
    "listen_interface": "0.0.0.0",
    "window_mb": 128,                 # 128 MiB default (configurable 16 MiB..3 GiB)
    "default_transfer_mode": "streaming",  # "streaming" (bounded buffer) | "temp_disk" (full-speed staging)
    "max_active_torrents": 2,         # Concurrent active torrents (1..10), each handling 1 file at a time
    "max_connections": 300,           # 10..1000 peers
    "max_uploads": 12,
    "download_rate_limit_kbps": 0,    # 0 = unlimited
    "upload_rate_limit_kbps": 0,      # 0 = unlimited (prevents ACK starvation on fast downloads)
    "default_conflict_action": "keep_both",
    "enable_dht": True,
    "enable_pex": True,
    "enable_lsd": True,               # Local Service Discovery helps on home LAN/NAS
    "enable_upnp": True,
    "enable_natpmp": True,
    "enable_utp": False,              # TCP-first default avoids Docker NAT uTP LEDBAT throttling
    "encryption_mode": "enabled",     # disabled | enabled | forced
    "anonymous_mode": False,
    "extra_trackers": "",
    "proxy_type": "none",             # none | socks5 | socks4 | http
    "proxy_hostname": "",
    "proxy_port": 1080,
    "proxy_username": "",
    "proxy_password": "",
    "proxy_peer_connections": True,
    "proxy_tracker_connections": True,
    "proxy_hostnames": True,
    "force_proxy": False,
    "perf_v2_migrated": True,
    "perf_v3_migrated": True,
}

# Linux fallocate flags for releasing already-streamed blocks back to the OS
_FALLOC_FL_KEEP_SIZE = 0x01
_FALLOC_FL_PUNCH_HOLE = 0x02
_libc = None
try:
    _libc = ctypes.CDLL("libc.so.6", use_errno=True)
    _libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_longlong, ctypes.c_longlong]
    _libc.fallocate.restype = ctypes.c_int
except Exception:
    _libc = None


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _punch_hole_fd(fd: int, offset: int, length: int):
    """Immediately release already-uploaded byte blocks back to the OS kernel."""
    if _libc is None or fd is None or length <= 0 or offset < 0:
        return False
    try:
        res = _libc.fallocate(fd, _FALLOC_FL_PUNCH_HOLE | _FALLOC_FL_KEEP_SIZE, int(offset), int(length))
        return res == 0
    except Exception:
        return False


def _sanitize_rel_path(raw_path: str) -> str:
    cleaned = str(raw_path or "").replace("\x00", "").replace("\\", "/").strip("/")
    parts = [p.strip() for p in cleaned.split("/") if p.strip() and p.strip() not in (".", "..")]
    if not parts:
        return "file"
    safe_parts = [re.sub(r'[<>:"|?*\x00-\x1f]+', "_", p) for p in parts]
    return "/".join(safe_parts)


def _is_valid_wg_key(val: str) -> bool:
    s = str(val or "").strip()
    if len(s) != 44 or not s.endswith("="):
        return False
    try:
        raw = base64.b64decode(s, validate=True)
        return len(raw) == 32
    except Exception:
        return False


def _mask_wg_conf(raw_text: str) -> str:
    out_lines = []
    for line in str(raw_text or "").splitlines():
        m = re.match(r"^(\s*(?:PrivateKey|PresharedKey)\s*=\s*)(.+)$", line, flags=re.IGNORECASE)
        if m:
            prefix, secret_val = m.group(1), m.group(2).strip()
            if _is_valid_wg_key(secret_val):
                out_lines.append(f"{prefix}{secret_val[:4]}••••••••••••••••••••••••••••••••••••{secret_val[-4:]}")
            else:
                out_lines.append(f"{prefix}{secret_val}")
        else:
            out_lines.append(line)
    return "\n".join(out_lines)


def parse_wireguard_conf(raw_text: str, name: str = "", filename: str = "") -> dict:
    """
    Parse and validate a WireGuard .conf file ([Interface] and [Peer]).
    Ignores wg-quick shell hooks (PreUp/PostUp/PreDown/PostDown) for security.
    """
    text = str(raw_text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        raise ValueError("WireGuard configuration text is empty")
    if len(text) > 128 * 1024:
        raise ValueError("WireGuard configuration file exceeds 128 KiB limit")

    section = ""
    iface = {}
    peer = {}

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip().lower()
        # Strip inline comments unless part of base64 key
        val = v.strip()
        if key not in ("privatekey", "publickey", "presharedkey") and " #" in val:
            val = val.split(" #", 1)[0].strip()

        if section == "interface":
            if key in ("address", "dns") and key in iface:
                iface[key] = f"{iface[key]}, {val}"
            else:
                iface[key] = val
        elif section == "peer":
            if key == "allowedips" and key in peer:
                peer[key] = f"{peer[key]}, {val}"
            else:
                peer[key] = val

    if not iface:
        raise ValueError("Missing [Interface] section in WireGuard configuration")
    if not peer:
        raise ValueError("Missing [Peer] section in WireGuard configuration")

    priv_key = iface.get("privatekey", "").strip()
    address_raw = iface.get("address", "").strip()
    dns_raw = iface.get("dns", "").strip()
    mtu_raw = iface.get("mtu", "").strip()
    listen_port_raw = iface.get("listenport", "").strip()

    pub_key = peer.get("publickey", "").strip()
    psk_key = peer.get("presharedkey", "").strip()
    endpoint_raw = peer.get("endpoint", "").strip()
    allowed_ips_raw = peer.get("allowedips", "0.0.0.0/0").strip() or "0.0.0.0/0"
    keepalive_raw = peer.get("persistentkeepalive", "25").strip() or "25"

    if not priv_key:
        raise ValueError("Missing 'PrivateKey' under [Interface]")
    if not address_raw:
        raise ValueError("Missing 'Address' under [Interface] (e.g. 10.5.0.2/32)")
    if not pub_key:
        raise ValueError("Missing 'PublicKey' under [Peer]")
    if not endpoint_raw:
        raise ValueError("Missing 'Endpoint' under [Peer] (e.g. 187.15.155.152:51820)")

    # Extract primary IPv4 address from Address list
    addr_list = [a.strip() for a in address_raw.split(",") if a.strip()]
    primary_ipv4 = ""
    for a in addr_list:
        ip_only = a.split("/")[0].strip()
        if ":" not in ip_only and re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", ip_only):
            primary_ipv4 = ip_only
            break
    if not primary_ipv4 and addr_list:
        primary_ipv4 = addr_list[0].split("/")[0].strip()

    # Parse endpoint host:port
    ep_host = endpoint_raw
    ep_port = 51820
    if endpoint_raw.startswith("[") and "]:" in endpoint_raw:
        h_part, p_part = endpoint_raw.rsplit("]:", 1)
        ep_host = h_part + "]"
        try:
            ep_port = int(p_part)
        except Exception:
            ep_port = 51820
    elif ":" in endpoint_raw:
        h_part, p_part = endpoint_raw.rsplit(":", 1)
        ep_host = h_part.strip()
        try:
            ep_port = int(p_part.strip())
        except Exception:
            ep_port = 51820
    ep_port = max(1, min(65535, ep_port))

    mtu = None
    if mtu_raw:
        try:
            mtu = max(1200, min(1500, int(mtu_raw)))
        except Exception:
            mtu = None

    listen_port = None
    if listen_port_raw:
        try:
            listen_port = max(1024, min(65535, int(listen_port_raw)))
        except Exception:
            listen_port = None

    try:
        keepalive = max(0, min(3600, int(keepalive_raw)))
    except Exception:
        keepalive = 25

    allowed_list = [c.strip() for c in allowed_ips_raw.split(",") if c.strip()]
    priv_valid = _is_valid_wg_key(priv_key)
    pub_valid = _is_valid_wg_key(pub_key)
    psk_valid = (not psk_key) or _is_valid_wg_key(psk_key)
    keys_valid = bool(priv_valid and pub_valid and psk_valid)

    warnings = []
    if not priv_valid:
        warnings.append("Interface PrivateKey is a placeholder or not a valid 44-character base64 WireGuard key")
    if not pub_valid:
        warnings.append("Peer PublicKey is a placeholder or not a valid 44-character base64 WireGuard key")
    if not psk_valid:
        warnings.append("Peer PresharedKey is not a valid 44-character base64 WireGuard key")

    clean_filename = re.sub(r'[^0-9a-zA-Z._\-]+', '_', (filename or "").strip())
    if clean_filename and not clean_filename.lower().endswith(".conf"):
        clean_filename += ".conf"

    clean_name = (name or "").strip()
    if not clean_name:
        if clean_filename:
            base_stem = re.sub(r"\.conf$", "", clean_filename, flags=re.IGNORECASE)
            # Strip random attachment hash suffix like ca2117_cec4d8a6 -> ca2117
            base_stem = re.sub(r"_[0-9a-f]{8}$", "", base_stem, flags=re.IGNORECASE)
            clean_name = f"{base_stem} ({ep_host}:{ep_port})"
        else:
            clean_name = f"WireGuard ({ep_host}:{ep_port})"
    if not clean_filename:
        slug = re.sub(r"[^0-9a-zA-Z._\-]+", "_", clean_name.split("(")[0].strip() or ep_host).strip("_") or "wg0"
        clean_filename = f"{slug}.conf"

    pub_preview = (
        f"{pub_key[:6]}…{pub_key[-6:]}"
        if len(pub_key) >= 16
        else pub_key
    )

    return {
        "name": clean_name[:120],
        "filename": clean_filename[:120],
        "raw_conf": text,
        "masked_conf": _mask_wg_conf(text),
        "private_key": priv_key,
        "public_key": pub_key,
        "public_key_preview": pub_preview,
        "preshared_key": psk_key,
        "address": ", ".join(addr_list),
        "ipv4": primary_ipv4,
        "dns": dns_raw or "1.1.1.1, 1.0.0.1",
        "mtu": mtu,
        "listen_port": listen_port,
        "endpoint": f"{ep_host}:{ep_port}",
        "endpoint_host": ep_host,
        "endpoint_port": ep_port,
        "allowed_ips": ", ".join(allowed_list),
        "allowed_ips_count": len(allowed_list),
        "persistent_keepalive": keepalive,
        "keys_valid": keys_valid,
        "key_warning": " · ".join(warnings),
    }


def _detect_wireguard_client_info() -> dict:
    """Check installed wireproxy and wireguard-tools versions inside the container."""
    wp_bin = shutil.which("wireproxy") or ("/usr/local/bin/wireproxy" if os.path.isfile("/usr/local/bin/wireproxy") else "")
    wg_bin = shutil.which("wg") or ("/usr/bin/wg" if os.path.isfile("/usr/bin/wg") else "")
    wp_ver = ""
    wg_ver = ""

    if wp_bin and os.access(wp_bin, os.X_OK):
        try:
            res = subprocess.run([wp_bin, "--version"], capture_output=True, text=True, timeout=4, shell=False)
            out = ((res.stdout or "") + " " + (res.stderr or "")).strip()
            m = re.search(r"version\s+([0-9]+\.[0-9]+\.[0-9A-Za-z.\-]+)", out, flags=re.IGNORECASE)
            wp_ver = f"v{m.group(1)}" if m else (out.splitlines()[0][:40] if out else "installed")
        except Exception:
            wp_ver = "installed"

    if wg_bin and os.access(wg_bin, os.X_OK):
        try:
            res = subprocess.run([wg_bin, "--version"], capture_output=True, text=True, timeout=4, shell=False)
            out = ((res.stdout or "") + " " + (res.stderr or "")).strip()
            m = re.search(r"(v[0-9]+\.[0-9]+\.[0-9A-Za-z.\-]+)", out)
            wg_ver = m.group(1) if m else (out.split()[0][:40] if out else "installed")
        except Exception:
            wg_ver = "installed"

    parts = []
    if wp_ver:
        parts.append(f"wireproxy {wp_ver}")
    if wg_ver:
        parts.append(f"wg {wg_ver}")

    return {
        "available": bool(wp_ver or wg_ver),
        "wireproxy_bin": wp_bin if wp_ver else "",
        "wireproxy_version": wp_ver,
        "wg_bin": wg_bin if wg_ver else "",
        "wg_version": wg_ver,
        "version_summary": " · ".join(parts) if parts else "",
    }


# ── Pure-Python Bencode Parser (for instant, dependency-free .torrent inspection) ──
def _bdecode_next(data: bytes, idx: int, depth: int = 0):
    if depth > 64:
        raise ValueError("Torrent metadata nesting too deep")
    if idx >= len(data):
        raise ValueError("Unexpected end of bencoded data")
    ch = data[idx:idx + 1]
    if ch == b"i":
        end = data.index(b"e", idx + 1)
        val = int(data[idx + 1:end])
        return val, end + 1
    if ch == b"l":
        idx += 1
        out = []
        while idx < len(data) and data[idx:idx + 1] != b"e":
            item, idx = _bdecode_next(data, idx, depth + 1)
            out.append(item)
        if idx >= len(data):
            raise ValueError("Unterminated bencode list")
        return out, idx + 1
    if ch == b"d":
        idx += 1
        out = {}
        while idx < len(data) and data[idx:idx + 1] != b"e":
            key, idx = _bdecode_next(data, idx, depth + 1)
            if not isinstance(key, bytes):
                raise ValueError("Bencode dictionary keys must be bytes")
            val_start = idx
            val, idx = _bdecode_next(data, idx, depth + 1)
            out[key] = val
            if depth == 0 and key == b"info":
                out[b"__raw_info__"] = data[val_start:idx]
        if idx >= len(data):
            raise ValueError("Unterminated bencode dict")
        return out, idx + 1
    if b"0" <= ch <= b"9":
        colon = data.index(b":", idx)
        length = int(data[idx:colon])
        if length < 0:
            raise ValueError("Invalid bencode byte string length")
        start = colon + 1
        end = start + length
        if end > len(data):
            raise ValueError("Truncated bencode byte string")
        return data[start:end], end
    raise ValueError(f"Invalid bencode token at offset {idx}")


def parse_torrent_bytes(raw_bytes: bytes):
    if not raw_bytes or len(raw_bytes) > MAX_TORRENT_FILE_BYTES:
        raise ValueError("Invalid or oversized .torrent file (max 15 MiB)")
    decoded, _ = _bdecode_next(raw_bytes, 0, 0)
    if not isinstance(decoded, dict) or not isinstance(decoded.get(b"info"), dict):
        raise ValueError("Missing torrent info dictionary")
    info = decoded[b"info"]
    raw_info = decoded.get(b"__raw_info__")
    info_hash = hashlib.sha1(raw_info).hexdigest().lower() if raw_info else secrets.token_hex(20)
    raw_name = info.get(b"name.utf-8") or info.get(b"name") or b"Torrent"
    name = raw_name.decode("utf-8", errors="replace").strip() or "Torrent"
    piece_length = int(info.get(b"piece length") or 0)

    files = []
    if b"files" in info and isinstance(info[b"files"], list):
        offset = 0
        root_dir = _sanitize_rel_path(name)
        for idx, entry in enumerate(info[b"files"]):
            if not isinstance(entry, dict):
                continue
            path_parts = entry.get(b"path.utf-8") or entry.get(b"path") or []
            decoded_parts = [
                (p.decode("utf-8", errors="replace") if isinstance(p, bytes) else str(p))
                for p in path_parts
            ]
            # Skip BitTorrent padding files
            if any(p.startswith("_____padding_file_") for p in decoded_parts):
                offset += int(entry.get(b"length") or 0)
                continue
            rel_sub = _sanitize_rel_path("/".join(decoded_parts))
            rel_path = _sanitize_rel_path(f"{root_dir}/{rel_sub}")
            size = max(0, int(entry.get(b"length") or 0))
            files.append({
                "index": idx,
                "name": posixpath.basename(rel_path),
                "relative_path": rel_path,
                "size": size,
                "offset": offset,
                "selected": True,
                "uploaded_bytes": 0,
                "status": "queued",
                "error": "",
                "cloud_file_id": "",
            })
            offset += size
    elif b"file tree" in info and isinstance(info[b"file tree"], dict):
        # BitTorrent v2 (BEP 52) file tree support
        root_dir = _sanitize_rel_path(name)
        v2_entries = []

        def _walk_v2(node, prefix):
            for k, v in node.items():
                if not isinstance(v, dict):
                    continue
                if k == b"" and b"length" in v:
                    v2_entries.append((list(prefix), max(0, int(v.get(b"length") or 0))))
                else:
                    seg = k.decode("utf-8", errors="replace") if isinstance(k, bytes) else str(k)
                    _walk_v2(v, prefix + [seg])

        _walk_v2(info[b"file tree"], [])
        offset = 0
        for idx, (parts, size) in enumerate(v2_entries):
            rel_sub = _sanitize_rel_path("/".join(parts)) if parts else root_dir
            rel_path = _sanitize_rel_path(f"{root_dir}/{rel_sub}") if len(v2_entries) > 1 else rel_sub
            files.append({
                "index": idx,
                "name": posixpath.basename(rel_path),
                "relative_path": rel_path,
                "size": size,
                "offset": offset,
                "selected": True,
                "uploaded_bytes": 0,
                "status": "queued",
                "error": "",
                "cloud_file_id": "",
            })
            offset += size
    else:
        size = max(0, int(info.get(b"length") or 0))
        rel_path = _sanitize_rel_path(name)
        files.append({
            "index": 0,
            "name": posixpath.basename(rel_path),
            "relative_path": rel_path,
            "size": size,
            "offset": 0,
            "selected": True,
            "uploaded_bytes": 0,
            "status": "queued",
            "error": "",
            "cloud_file_id": "",
        })

    trackers = []
    if isinstance(decoded.get(b"announce"), bytes):
        trackers.append(decoded[b"announce"].decode("utf-8", errors="replace"))
    if isinstance(decoded.get(b"announce-list"), list):
        for tier in decoded[b"announce-list"]:
            if isinstance(tier, list):
                for tr in tier:
                    if isinstance(tr, bytes):
                        u = tr.decode("utf-8", errors="replace")
                        if u not in trackers:
                            trackers.append(u)

    total_bytes = sum(f["size"] for f in files)
    return {
        "source_type": "torrent_file",
        "info_hash": info_hash,
        "name": name,
        "piece_length": piece_length,
        "total_bytes": total_bytes,
        "files": files,
        "trackers": trackers[:25],
        "metadata_ready": True,
    }


def parse_magnet_uri(magnet_uri: str):
    uri = str(magnet_uri or "").strip()
    if not uri.lower().startswith("magnet:?"):
        raise ValueError("Magnet URI must start with 'magnet:?'")
    parsed = urlparse(uri)
    qs = parse_qs(parsed.query)
    xts = qs.get("xt") or []
    info_hash = ""
    for xt in xts:
        low = xt.strip().lower()
        if low.startswith("urn:btih:"):
            h = low[len("urn:btih:"):].strip()
            if len(h) == 40 and re.fullmatch(r"[0-9a-f]{40}", h):
                info_hash = h
                break
            if len(h) == 32:
                try:
                    info_hash = base64.b32decode(h.upper()).hex().lower()
                    break
                except Exception:
                    pass
        elif low.startswith("urn:btmh:"):
            h = low[len("urn:btmh:"):].strip()
            if len(h) >= 40:
                info_hash = h
                break
    if not info_hash:
        raise ValueError("Invalid magnet link: missing valid BitTorrent info-hash (xt=urn:btih:...)")
    dn_list = qs.get("dn") or []
    name = unquote(dn_list[0]).strip() if dn_list else f"Torrent {info_hash[:10]}"
    trackers = [unquote(t).strip() for t in (qs.get("tr") or []) if t.strip()]
    return {
        "source_type": "magnet",
        "magnet_uri": uri,
        "info_hash": info_hash,
        "name": name or f"Torrent {info_hash[:10]}",
        "piece_length": 0,
        "total_bytes": 0,
        "files": [],
        "trackers": trackers[:25],
        "metadata_ready": False,
    }


class _TorrentSequentialReader:
    """
    Non-seekable streaming reader for FileJump (_MultipartStreamReader / WebDAV PUT)
    that pulls verified sequential bytes directly from libtorrent's bounded sliding
    window and releases completed prior pieces via Linux fallocate hole-punching.
    """

    def __init__(self, streamer, file_idx: int, file_size: int, file_offset: int, backing_path: Path):
        self._streamer = streamer
        self._file_idx = file_idx
        self._file_size = int(file_size)
        self._file_offset = int(file_offset)
        self._backing_path = backing_path
        self._pos = 0
        self._punched_up_to = 0
        self._fd = None
        self._closed = False

    def __len__(self):
        return self._file_size

    def _ensure_fd(self):
        if self._fd is None:
            self._fd = os.open(str(self._backing_path), os.O_RDWR)
        return self._fd

    def read(self, size: int = 524288) -> bytes:
        if self._closed or self._pos >= self._file_size:
            return b""
        if size is None or size <= 0:
            size = 524288
        want = min(int(size), self._file_size - self._pos)
        if want <= 0:
            return b""

        abs_start = self._file_offset + self._pos
        ready_len = self._streamer.wait_for_range(abs_start, want, self._file_idx, self._pos)
        if ready_len <= 0:
            return b""

        chunk, self._fd = self._streamer.read_flushed_bytes(
            self._backing_path, self._pos, ready_len, fd=self._fd
        )
        self._pos += len(chunk)

        # Only punch holes strictly on completed prior pieces (aligned to 4 KiB)
        # so we never zero bytes inside a piece libtorrent may still be verifying or seeding
        pl = self._streamer.piece_length
        safe_boundary = ((max(0, self._pos - pl)) // 4096) * 4096
        if safe_boundary > self._punched_up_to and self._fd is not None:
            _punch_hole_fd(self._fd, self._punched_up_to, safe_boundary - self._punched_up_to)
            self._punched_up_to = safe_boundary

        is_eof = self._pos >= self._file_size
        self._streamer.on_bytes_streamed(self._file_idx, self._pos, len(chunk), force_stats=is_eof)
        return chunk

    def close(self):
        self._closed = True
        if self._fd is not None:
            try:
                if self._file_size > self._punched_up_to:
                    _punch_hole_fd(self._fd, self._punched_up_to, self._file_size - self._punched_up_to)
            except Exception:
                pass
            try:
                os.close(self._fd)
            except Exception:
                pass
            self._fd = None


class _LocalFileUploadReader:
    """
    Sequential non-seekable reader for Temp-Disk Staging Phase 2 uploads (FileJump),
    streaming 512 KiB chunks directly from an already-completed local file at full line
    speed with constant < 2 MiB RAM while reporting live upload progress and honoring aborts.
    """

    def __init__(self, streamer, file_idx: int, file_size: int, backing_path: Path):
        self._streamer = streamer
        self._file_idx = file_idx
        self._file_size = int(file_size)
        self._backing_path = backing_path
        self._pos = 0
        self._fd = None
        self._closed = False

    def __len__(self):
        return self._file_size

    def read(self, size: int = 524288) -> bytes:
        if self._closed or self._pos >= self._file_size:
            return b""
        self._streamer._check_abort()
        if self._fd is None:
            self._fd = os.open(str(self._backing_path), os.O_RDONLY)
        rem = self._file_size - self._pos
        want = rem if (size is None or size <= 0) else min(int(size), rem)
        want = min(want, 2 * 1024 * 1024)
        if want <= 0:
            return b""
        chunk = os.pread(self._fd, want, self._pos)
        if not chunk:
            return b""
        self._pos += len(chunk)
        is_eof = self._pos >= self._file_size
        self._streamer.on_temp_bytes_uploaded(self._file_idx, self._pos, len(chunk), force_stats=is_eof)
        return chunk

    def close(self):
        self._closed = True
        if self._fd is not None:
            try:
                os.close(self._fd)
            except Exception:
                pass
            self._fd = None


def _summarize_peer_info(handle, include_top_peers: bool = False):
    """
    Inspect live libtorrent peer telemetry (TCP vs uTP, incoming vs outgoing,
    unchoked downloading vs choked) counting only established connected peers
    so ratios strictly match `num_peers` across libtorrent 1.2 & 2.0.
    """
    summary = {
        "connected_peers": 0,
        "connecting_peers": 0,
        "tcp_peers": 0,
        "utp_peers": 0,
        "tcp_down_rate": 0,
        "utp_down_rate": 0,
        "incoming_peers": 0,
        "outgoing_peers": 0,
        "unchoked_peers": 0,
        "choked_peers": 0,
        "snubbed_peers": 0,
        "top_peers": [],
    }
    if handle is None:
        return summary
    try:
        peers = handle.get_peer_info() or []
    except Exception:
        return summary

    peer_rows = []
    for p in peers:
        try:
            flags = int(getattr(p, "flags", 0) or 0)
            # Exclude half-open connecting/handshaking sockets from established peer metrics
            # libtorrent peer_info flags: 0x0010 handshake, 0x0040 connecting
            handshake_flag = int(getattr(p, "handshake", 0x0010) or 0x0010)
            connecting_flag = int(getattr(p, "connecting", 0x0040) or 0x0040)
            if flags & (handshake_flag | connecting_flag):
                summary["connecting_peers"] += 1
                continue

            summary["connected_peers"] += 1
            down_speed = int(getattr(p, "payload_down_speed", 0) or getattr(p, "down_speed", 0) or 0)
            up_speed = int(getattr(p, "payload_up_speed", 0) or getattr(p, "up_speed", 0) or 0)
            # libtorrent peer_info flags:
            # 0x0001 interesting, 0x0002 choked, 0x0004 remote_interested, 0x0008 remote_choked,
            # 0x0020 local_connection (outgoing), 0x0080 snubbed, 0x20000 utp_socket (1<<17)
            utp_flag = int(getattr(p, "utp_socket", 0x20000) or 0x20000)
            local_flag = int(getattr(p, "local_connection", 0x0020) or 0x0020)
            remote_choked_flag = int(getattr(p, "remote_choked", 0x0008) or 0x0008)
            snubbed_flag = int(getattr(p, "snubbed", 0x0080) or 0x0080)

            is_utp = bool(flags & utp_flag)
            is_outgoing = bool(flags & local_flag)
            is_choked = bool(flags & remote_choked_flag)
            is_snubbed = bool(flags & snubbed_flag)

            if is_utp:
                summary["utp_peers"] += 1
                summary["utp_down_rate"] += down_speed
            else:
                summary["tcp_peers"] += 1
                summary["tcp_down_rate"] += down_speed

            if is_outgoing:
                summary["outgoing_peers"] += 1
            else:
                summary["incoming_peers"] += 1

            if is_snubbed:
                summary["snubbed_peers"] += 1
            if is_choked:
                summary["choked_peers"] += 1
            else:
                summary["unchoked_peers"] += 1

            if include_top_peers:
                ip_tuple = getattr(p, "ip", ("", 0))
                if isinstance(ip_tuple, (tuple, list)) and len(ip_tuple) >= 2:
                    ip_str = f"{ip_tuple[0]}:{ip_tuple[1]}"
                else:
                    ip_str = str(ip_tuple or "")
                raw_client = getattr(p, "client", b"")
                if isinstance(raw_client, bytes):
                    client_str = raw_client.decode("utf-8", errors="replace").strip()
                else:
                    client_str = str(raw_client or "").strip()
                state_lbl = "downloading" if down_speed > 0 else ("snubbed" if is_snubbed else ("choked" if is_choked else "unchoked"))
                peer_rows.append({
                    "ip": ip_str,
                    "protocol": "uTP" if is_utp else "TCP",
                    "direction": "out" if is_outgoing else "in",
                    "down_rate": down_speed,
                    "up_rate": up_speed,
                    "progress": round(float(getattr(p, "progress", 0.0) or 0.0) * 100.0, 1),
                    "client": client_str[:48] or "Unknown",
                    "state": state_lbl,
                })
        except Exception:
            continue

    if include_top_peers and peer_rows:
        peer_rows.sort(key=lambda r: (r["down_rate"], r["state"] == "downloading", r["up_rate"]), reverse=True)
        summary["top_peers"] = peer_rows[:12]
    return summary


class _ActiveJobStreamer:
    """
    Manages piece prioritization and live telemetry for an active libtorrent handle:
    - In 'streaming' mode: uniform rarest-first priority (4) across the full sliding
      window [cursor .. cursor + window_pieces - 1] with incremental edge updates and
      conservative stall-only rescue so peers saturate bandwidth in parallel.
    - In 'temp_disk' mode: unrestricted rarest-first priority (4) across 100% of the
      active file for maximum desktop-class download throughput prior to cloud upload.
    """

    def __init__(self, manager, job_id: str, handle, tinfo, save_dir: Path, window_bytes: int, transfer_mode: str = "streaming"):
        self.manager = manager
        self.job_id = job_id
        self.handle = handle
        self.tinfo = tinfo
        self.save_dir = save_dir
        self.transfer_mode = "temp_disk" if transfer_mode == "temp_disk" else "streaming"
        self.piece_length = max(16384, int(tinfo.piece_length()))
        self.num_pieces = max(1, int(tinfo.num_pieces()))
        self._win_lock = threading.RLock()
        self.window_bytes = max(8 * 1024 * 1024, int(window_bytes))
        self.window_pieces = self._compute_window_pieces(self.window_bytes)
        self._active_window_start = -1
        self._active_window_end = -1
        self._piece_prios = None
        self._stalled_deadline_piece = -1
        self._cursor_piece = 0
        self._file_last_piece = max(0, self.num_pieces - 1)
        self._last_stat_ts = 0.0
        self._last_peer_inspect_ts = 0.0
        self._cached_peer_summary = {}
        self._last_reannounce_ts = time.time()
        self._up_samples = deque()  # (timestamp, bytes_delta) over 6s rolling window
        self._last_up_event_ts = 0.0
        self._up_rate = 0
        self._stop_event = threading.Event()
        try:
            self.handle.set_sequential_download(False)
        except Exception:
            pass
        self._prefetch_thread = threading.Thread(
            target=self._prefetch_loop,
            name=f"sagedrive-prefetch-{job_id}",
            daemon=True,
        )
        self._prefetch_thread.start()

    def _compute_window_pieces(self, window_bytes: int) -> int:
        needed = int(math.ceil(max(8 * 1024 * 1024, int(window_bytes)) / float(self.piece_length)))
        return max(8, min(16384, self.num_pieces, needed))

    def request_stop(self):
        self._stop_event.set()

    def update_window_bytes(self, new_window_bytes: int):
        with self._win_lock:
            self.window_bytes = max(8 * 1024 * 1024, int(new_window_bytes))
            self.window_pieces = self._compute_window_pieces(self.window_bytes)
            if self._active_window_start >= 0:
                self.set_window(self._cursor_piece, self._file_last_piece, force=True)

    def _prefetch_loop(self):
        """
        Periodically slides the piece window edges and refreshes live stats while
        cloud/NAS destination writes are in flight, without disturbing active peer pipelines.
        """
        while not self._stop_event.wait(timeout=0.5):
            try:
                if self._stop_event.is_set():
                    break
                with self._win_lock:
                    cur = self._cursor_piece
                    last_p = self._file_last_piece
                    if self._active_window_start >= 0:
                        self.set_window(cur, last_p, force=False)
                self.refresh_stats(cur, last_p, force=False)
            except Exception:
                pass

    def _check_abort(self):
        if self._stop_event.is_set():
            raise InterruptedError("Torrent transfer paused or cancelled")
        job = self.manager._get_job_ref(self.job_id)
        if not job or job.get("status") in ("paused", "cancelled"):
            raise InterruptedError("Torrent transfer paused or cancelled")

    def file_piece_bounds(self, file_idx: int):
        finfo = self.tinfo.files()
        f_off = int(finfo.file_offset(file_idx))
        f_sz = int(finfo.file_size(file_idx))
        if f_sz <= 0:
            p = max(0, min(self.num_pieces - 1, f_off // self.piece_length))
            return p, p
        first_p = max(0, min(self.num_pieces - 1, f_off // self.piece_length))
        last_p = max(first_p, min(self.num_pieces - 1, (f_off + f_sz - 1) // self.piece_length))
        return first_p, last_p

    def set_full_file_window(self, first_piece: int, last_piece: int, force: bool = True):
        """
        Temp-Disk Staging mode: enable uniform rarest-first priority (4) across 100%
        of the active file's pieces with zero sliding-window restriction.
        """
        with self._win_lock:
            first_piece = max(0, min(first_piece, self.num_pieces - 1))
            last_piece = max(first_piece, min(last_piece, self.num_pieces - 1))
            self._cursor_piece = first_piece
            self._file_last_piece = last_piece
            desired = [0] * self.num_pieces
            for p in range(first_piece, last_piece + 1):
                desired[p] = 4
            if force or self._piece_prios != desired:
                self.handle.prioritize_pieces(desired)
                self._piece_prios = desired
            self._active_window_start = first_piece
            self._active_window_end = last_piece

    def clear_all_priorities(self):
        with self._win_lock:
            desired = [0] * self.num_pieces
            try:
                self.handle.prioritize_pieces(desired)
            except Exception:
                pass
            self._piece_prios = desired

    def set_window(self, start_piece: int, file_last_piece: int, force: bool = False):
        """
        True uniform rarest-first parallel fill across [start_piece .. end_piece]:
        - Every piece in the active window gets uniform priority 4 (zero head-piece
          priority-6 funneling that starves parallel peer picking across 70+ seeders).
        - Incremental `piece_priority(p, prio)` updates for edge shifts so libtorrent's
          piece picker and in-flight requests are never reset mid-download.
        - In temp_disk mode, keeps the entire file active at uniform priority 4.
        """
        if self.transfer_mode == "temp_disk":
            return
        with self._win_lock:
            start_piece = max(0, min(start_piece, self.num_pieces - 1))
            file_last_piece = max(start_piece, min(file_last_piece, self.num_pieces - 1))
            self._cursor_piece = start_piece
            self._file_last_piece = file_last_piece

            end_piece = min(file_last_piece, start_piece + self.window_pieces - 1)

            any_missing = False
            for p in range(start_piece, end_piece + 1):
                if not self.handle.have_piece(p):
                    any_missing = True
                    break

            desired = [0] * self.num_pieces
            for p in range(start_piece, end_piece + 1):
                desired[p] = 4

            # If every piece in this window is already verified, keep the next piece at priority 1
            # so libtorrent stays in downloading state and keeps seeders connected
            if not any_missing and end_piece + 1 < self.num_pieces:
                desired[end_piece + 1] = 1

            prev = self._piece_prios
            if force or prev is None or len(prev) != self.num_pieces:
                self.handle.prioritize_pieces(desired)
                self._piece_prios = desired
                self._active_window_start = start_piece
                self._active_window_end = end_piece
                return

            diffs = [p for p in range(self.num_pieces) if desired[p] != prev[p]]
            if not diffs:
                self._active_window_start = start_piece
                self._active_window_end = end_piece
                return

            if len(diffs) <= 64 and hasattr(self.handle, "piece_priority"):
                for p in diffs:
                    try:
                        self.handle.piece_priority(p, desired[p])
                    except Exception:
                        pass
            else:
                self.handle.prioritize_pieces(desired)

            self._piece_prios = desired
            self._active_window_start = start_piece
            self._active_window_end = end_piece

    def peek_contiguous_ready_bytes(self, abs_start: int, max_want: int, file_idx: int) -> int:
        """
        Return how many contiguous verified bytes starting at `abs_start` are already
        available in the sliding window (up to `max_want`), allowing Google Drive and
        SMB uploads to burst larger chunks whenever the buffer is ahead.
        """
        piece_idx = abs_start // self.piece_length
        if not self.handle.have_piece(piece_idx):
            return 0
        offset_in_piece = abs_start % self.piece_length
        ready = min(max_want, self.piece_length - offset_in_piece)
        cur_p = piece_idx + 1
        while ready < max_want and cur_p < self.num_pieces and self.handle.have_piece(cur_p):
            ready = min(max_want, ready + self.piece_length)
            cur_p += 1
        return ready

    def _estimate_window_usage(self, cursor_piece: int, file_last_piece: int):
        """
        Compute live buffer usage inside [cursor_piece .. active_window_end]:
        - buffered_ahead_bytes: verified completed pieces waiting to be uploaded
        - in_flight_bytes: partially downloaded block bytes currently arriving from peers
        - total_used: buffered_ahead_bytes + in_flight_bytes (clamped to window_bytes)
        """
        end_p = min(
            file_last_piece,
            self.num_pieces - 1,
            max(cursor_piece + self.window_pieces - 1, self._active_window_end),
        )
        buffered_ahead = 0
        have_set = set()
        for p in range(cursor_piece, end_p + 1):
            if self.handle.have_piece(p):
                buffered_ahead += self.piece_length
                have_set.add(p)

        in_flight = 0
        try:
            dl_queue = self.handle.get_download_queue() or []
            for item in dl_queue:
                if not isinstance(item, dict):
                    continue
                pidx = int(item.get("piece_index", -1))
                if pidx < cursor_piece or pidx > end_p or pidx in have_set:
                    continue
                blocks = item.get("blocks")
                if isinstance(blocks, list) and blocks:
                    p_bytes = 0
                    for blk in blocks:
                        if not isinstance(blk, dict):
                            continue
                        bsz = int(blk.get("block_size") or 16384)
                        bp = int(blk.get("bytes_progress") or 0)
                        bstate = int(blk.get("state") or 0)
                        # state 2=writing, 3=finished; state 1=requested (may carry partial progress)
                        if bstate >= 2:
                            p_bytes += bsz
                        elif bp > 0:
                            p_bytes += min(bp, bsz)
                    in_flight += min(self.piece_length, p_bytes)
                else:
                    fin_blocks = int(item.get("finished") or 0) + int(item.get("writing") or 0)
                    if fin_blocks > 0:
                        in_flight += min(self.piece_length, fin_blocks * 16384)
        except Exception:
            pass

        buffered_ahead = min(buffered_ahead, self.window_bytes)
        total_used = min(self.window_bytes, buffered_ahead + in_flight)
        in_flight = max(0, total_used - buffered_ahead)
        return total_used, buffered_ahead, in_flight

    def _compute_smoothed_upload_rate(self, now: float) -> int:
        # Keep a 6-second rolling window so 8–16 MiB Google Drive chunks produce a steady Write -> speed
        cutoff = now - 6.0
        while self._up_samples and self._up_samples[0][0] < cutoff:
            self._up_samples.popleft()
        if not self._up_samples:
            # Decay cleanly to 0 if no bytes were pushed for > 10s
            if self._last_up_event_ts <= 0 or (now - self._last_up_event_ts) > 10.0:
                self._up_rate = 0
            return self._up_rate
        total_b = sum(b for _, b in self._up_samples)
        span = max(1.5, min(6.0, now - self._up_samples[0][0]))
        inst_rate = int(total_b / span)
        self._up_rate = inst_rate if self._up_rate <= 0 else int(0.65 * inst_rate + 0.35 * self._up_rate)
        return self._up_rate

    def _piece_in_flight_bytes(self, target_piece: int) -> int:
        try:
            dl_queue = self.handle.get_download_queue() or []
            for item in dl_queue:
                if not isinstance(item, dict):
                    continue
                if int(item.get("piece_index", -1)) != target_piece:
                    continue
                blocks = item.get("blocks")
                if isinstance(blocks, list) and blocks:
                    p_bytes = 0
                    for blk in blocks:
                        if not isinstance(blk, dict):
                            continue
                        bsz = int(blk.get("block_size") or 16384)
                        bp = int(blk.get("bytes_progress") or 0)
                        bstate = int(blk.get("state") or 0)
                        if bstate >= 2:
                            p_bytes += bsz
                        elif bp > 0:
                            p_bytes += min(bp, bsz)
                    return min(self.piece_length, p_bytes)
                fin_blocks = int(item.get("finished") or 0) + int(item.get("writing") or 0)
                return min(self.piece_length, fin_blocks * 16384)
        except Exception:
            pass
        return 0

    def refresh_stats(self, cursor_piece: int = 0, file_last_piece: int = 0, force: bool = False):
        now = time.time()
        if not force and (now - self._last_stat_ts) < 0.6:
            return
        self._last_stat_ts = now
        try:
            st = self.handle.status()
            dl_rate = int(getattr(st, "download_payload_rate", 0) or getattr(st, "download_rate", 0) or 0)
            peer_ul_rate = int(getattr(st, "upload_payload_rate", 0) or getattr(st, "upload_rate", 0) or 0)
            peers = int(getattr(st, "num_peers", 0) or 0)
            seeds = int(getattr(st, "num_seeds", 0) or 0)
            if peers == 0 and (now - self._last_reannounce_ts) > 15.0:
                self._last_reannounce_ts = now
                try:
                    self.handle.force_reannounce()
                    self.handle.force_dht_announce()
                except Exception:
                    pass
        except Exception:
            dl_rate, peer_ul_rate, peers, seeds = 0, 0, 0, 0

        if force or (now - self._last_peer_inspect_ts) >= 2.0:
            self._last_peer_inspect_ts = now
            self._cached_peer_summary = _summarize_peer_info(self.handle, include_top_peers=False)

        ps = self._cached_peer_summary or {}
        up_rate = self._compute_smoothed_upload_rate(now)
        if self.transfer_mode == "temp_disk":
            win_used, buf_ahead, in_flight = 0, 0, 0
        else:
            win_used, buf_ahead, in_flight = self._estimate_window_usage(cursor_piece, file_last_piece)

        self.manager._update_live_stats(
            self.job_id,
            download_rate=dl_rate,
            peer_upload_rate=peer_ul_rate,
            upload_rate=up_rate,
            peers=peers,
            seeds=seeds,
            tcp_peers=int(ps.get("tcp_peers", 0)),
            utp_peers=int(ps.get("utp_peers", 0)),
            incoming_peers=int(ps.get("incoming_peers", 0)),
            unchoked_peers=int(ps.get("unchoked_peers", 0)),
            choked_peers=int(ps.get("choked_peers", 0)),
            window_bytes=win_used,
            buffered_ahead_bytes=buf_ahead,
            in_flight_bytes=in_flight,
            window_cap_bytes=self.window_bytes,
        )

    def read_flushed_bytes(self, backing_path: Path, file_pos: int, length: int, fd=None):
        """
        Safely open and pread verified piece bytes from libtorrent's sparse file.
        Handles async disk-cache flush latency in libtorrent 1.2 & 2.0 cleanly.
        """
        deadline = time.time() + 25.0
        flushed_once = False
        while True:
            self._check_abort()
            try:
                if fd is None:
                    if not backing_path.exists():
                        if not flushed_once:
                            flushed_once = True
                            try:
                                self.handle.flush_cache()
                            except Exception:
                                pass
                        if time.time() > deadline:
                            raise FileNotFoundError(f"Torrent backing file not flushed to scratch: {backing_path.name}")
                        time.sleep(0.05)
                        continue
                    fd = os.open(str(backing_path), os.O_RDWR)
                chunk = os.pread(fd, length, file_pos)
                if chunk and len(chunk) == length:
                    return chunk, fd
                if chunk and len(chunk) > 0:
                    return chunk, fd
                if not flushed_once:
                    flushed_once = True
                    try:
                        self.handle.flush_cache()
                    except Exception:
                        pass
                if time.time() > deadline:
                    raise RuntimeError(f"Timed out waiting for sparse torrent bytes at offset {file_pos} ({backing_path.name})")
                time.sleep(0.05)
            except FileNotFoundError:
                if time.time() > deadline:
                    raise
                time.sleep(0.05)

    def wait_for_range(self, abs_start: int, want: int, file_idx: int, file_pos: int) -> int:
        piece_idx = abs_start // self.piece_length
        offset_in_piece = abs_start % self.piece_length
        readable_in_piece = min(want, self.piece_length - offset_in_piece)

        finfo = self.tinfo.files()
        file_end_abs = finfo.file_offset(file_idx) + finfo.file_size(file_idx)
        file_last_piece = max(piece_idx, (max(0, file_end_abs - 1)) // self.piece_length)

        if piece_idx != self._active_window_start or file_last_piece != self._file_last_piece:
            self.set_window(piece_idx, file_last_piece, force=False)

        # Fast path: when piece is already verified in buffer, return immediately without
        # triggering libtorrent's expensive get_download_queue() IPC round-trip.
        if self.handle.have_piece(piece_idx):
            if (time.time() - self._last_stat_ts) >= 0.6:
                self.refresh_stats(piece_idx, file_last_piece, force=False)
            return readable_in_piece

        last_prog_ts = time.time()
        last_prog_bytes = self._piece_in_flight_bytes(piece_idx)
        while not self.handle.have_piece(piece_idx):
            self._check_abort()
            now = time.time()
            cur_bytes = self._piece_in_flight_bytes(piece_idx)
            if cur_bytes > last_prog_bytes:
                last_prog_bytes = cur_bytes
                last_prog_ts = now
            # Non-starving stall-only rescue: only nudge the cursor piece if zero new bytes
            # arrived for it across 6 full seconds (lets 70+ seeders run full rarest-first normally)
            if (now - last_prog_ts) >= 6.0 and self._stalled_deadline_piece != piece_idx:
                self._stalled_deadline_piece = piece_idx
                try:
                    self.handle.set_piece_deadline(piece_idx, 3000)
                except Exception:
                    pass
            self.refresh_stats(piece_idx, file_last_piece, force=False)
            time.sleep(0.08)

        if self._stalled_deadline_piece == piece_idx:
            try:
                if hasattr(self.handle, "reset_piece_deadline"):
                    self.handle.reset_piece_deadline(piece_idx)
            except Exception:
                pass
            self._stalled_deadline_piece = -1
        self.refresh_stats(piece_idx, file_last_piece, force=False)
        return readable_in_piece

    def wait_initial_buffer(self, file_idx: int, target_bytes: int = 4 * 1024 * 1024):
        """Wait until the first piece(s) of a file are verified before opening an HTTP upload stream."""
        finfo = self.tinfo.files()
        f_off = finfo.file_offset(file_idx)
        f_sz = finfo.file_size(file_idx)
        if f_sz <= 0:
            return
        first_p = f_off // self.piece_length
        last_p = (f_off + f_sz - 1) // self.piece_length
        need_end_p = min(last_p, (f_off + min(f_sz, target_bytes) - 1) // self.piece_length)
        self.set_window(first_p, last_p, force=True)
        for p in range(first_p, need_end_p + 1):
            if self.handle.have_piece(p):
                continue
            last_prog_ts = time.time()
            last_prog_bytes = self._piece_in_flight_bytes(p)
            while not self.handle.have_piece(p):
                self._check_abort()
                now = time.time()
                cur_bytes = self._piece_in_flight_bytes(p)
                if cur_bytes > last_prog_bytes:
                    last_prog_bytes = cur_bytes
                    last_prog_ts = now
                if (now - last_prog_ts) >= 6.0 and self._stalled_deadline_piece != p:
                    self._stalled_deadline_piece = p
                    try:
                        self.handle.set_piece_deadline(p, 3000)
                    except Exception:
                        pass
                self.refresh_stats(first_p, last_p, force=False)
                time.sleep(0.08)
            if self._stalled_deadline_piece == p:
                try:
                    if hasattr(self.handle, "reset_piece_deadline"):
                        self.handle.reset_piece_deadline(p)
                except Exception:
                    pass
        self._stalled_deadline_piece = -1
        self.refresh_stats(first_p, last_p, force=True)

    def on_bytes_streamed(self, file_idx: int, uploaded_bytes: int, delta: int, force_stats: bool = True):
        now = time.time()
        d = max(0, int(delta))
        if d > 0:
            self._up_samples.append((now, d))
            self._last_up_event_ts = now
        should_sync = force_stats or (now - self._last_stat_ts) >= 0.45
        if should_sync:
            self._compute_smoothed_upload_rate(now)
            self.manager._update_file_progress(self.job_id, file_idx, uploaded_bytes)
        try:
            finfo = self.tinfo.files()
            abs_pos = int(finfo.file_offset(file_idx)) + int(uploaded_bytes)
            cur_piece = max(0, min(self.num_pieces - 1, abs_pos // self.piece_length))
            _, last_piece = self.file_piece_bounds(file_idx)
            if cur_piece != self._active_window_start:
                self.set_window(cur_piece, last_piece, force=False)
            if should_sync:
                self.refresh_stats(cur_piece, last_piece, force=force_stats)
        except Exception:
            pass

    def on_temp_bytes_uploaded(self, file_idx: int, uploaded_bytes: int, delta: int, force_stats: bool = True):
        now = time.time()
        d = max(0, int(delta))
        if d > 0:
            self._up_samples.append((now, d))
            self._last_up_event_ts = now
        if force_stats or (now - self._last_stat_ts) >= 0.45:
            self._last_stat_ts = now
            up_rate = self._compute_smoothed_upload_rate(now)
            self.manager._update_file_progress(self.job_id, file_idx, uploaded_bytes)
            self.manager._update_live_stats(
                self.job_id,
                download_rate=0,
                upload_rate=up_rate,
                window_bytes=0,
                buffered_ahead_bytes=0,
                in_flight_bytes=0,
            )


class TorrentManager:
    def __init__(self, activity_logger=None):
        self._lock = threading.RLock()
        self._install_lock = threading.Lock()
        self._activity_logger = activity_logger
        self._jobs = []
        self._settings = dict(DEFAULT_SETTINGS)
        self._session = None
        self._active_streamers = {}  # job_id -> _ActiveJobStreamer
        self._active_handles = {}    # job_id -> libtorrent.torrent_handle (available immediately including metadata fetch)
        self._active_job_ids = set()
        self._wake_event = threading.Event()
        self._worker_started = False

        # WireGuard VPN (Torrent-Only) runtime state
        self._wg_state = {
            "enabled": False,
            "active_profile_id": "",
            "profiles": [],
        }
        self._wg_proc = None
        self._wg_runtime_mode = ""        # "wireproxy" | "kernel-wg" | "standby" | ""
        self._wg_runtime_status = "disabled"  # "connected" | "standby_sandbox" | "disabled" | "error"
        self._wg_runtime_message = "WireGuard VPN disabled (torrent traffic uses standard settings)"
        self._wg_active_ipv4 = ""

        # Live libtorrent alert collector & NAT/listen health snapshot
        self._alert_log = deque(maxlen=40)
        self._nat_status = {
            "listen_endpoints": [],
            "listen_error": "",
            "portmap_ok": False,
            "portmap_message": "Pending",
            "last_alert_at": "",
        }

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        TORRENT_META_DIR.mkdir(parents=True, exist_ok=True)
        SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)

        self._load_settings()
        self._load_wireguard_state()
        self._load_jobs()
        self._cleanup_orphaned_scratch()
        self._start_worker()

    def _cleanup_orphaned_scratch(self):
        """Remove ephemeral scratch directories unless belonging to a paused Temp-Disk job."""
        keep_ids = set()
        with self._lock:
            for j in self._jobs:
                if j.get("transfer_mode") == "temp_disk" and j.get("status") in ("paused", "queued", "error"):
                    keep_ids.add(j.get("id"))
        try:
            if SCRATCH_ROOT.exists():
                for child in SCRATCH_ROOT.iterdir():
                    if child.name not in keep_ids:
                        if child.is_dir():
                            shutil.rmtree(child, ignore_errors=True)
                        else:
                            try:
                                child.unlink(missing_ok=True)
                            except Exception:
                                pass
        except Exception:
            pass

    @staticmethod
    def _measure_path_usage(target: Path):
        """
        Compute actual block-allocated disk usage (st_blocks * 512) and logical size.
        Using st_blocks avoids misreporting Linux sparse hole-punched streaming files.
        """
        allocated = 0
        logical = 0
        file_count = 0
        latest_mtime = 0.0
        try:
            st_root = target.lstat()
            latest_mtime = float(st_root.st_mtime or 0.0)
            if not target.is_dir():
                blocks = getattr(st_root, "st_blocks", None)
                alloc = int(blocks * 512) if blocks is not None else int(st_root.st_size)
                return alloc, int(st_root.st_size), 1, latest_mtime
        except Exception:
            return 0, 0, 0, 0.0

        stack = [target]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(str(cur)) as it:
                    for entry in it:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(Path(entry.path))
                            else:
                                st = entry.stat(follow_symlinks=False)
                                blocks = getattr(st, "st_blocks", None)
                                alloc = int(blocks * 512) if blocks is not None else int(st.st_size)
                                allocated += alloc
                                logical += int(st.st_size)
                                file_count += 1
                                mt = float(st.st_mtime or 0.0)
                                if mt > latest_mtime:
                                    latest_mtime = mt
                        except Exception:
                            continue
            except Exception:
                continue
        return allocated, logical, file_count, latest_mtime

    @staticmethod
    def get_scratch_disk_info():
        try:
            SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
            usage = shutil.disk_usage(str(SCRATCH_ROOT))
            return {
                "path": str(SCRATCH_ROOT),
                "total_bytes": int(usage.total),
                "used_bytes": int(usage.used),
                "free_bytes": int(usage.free),
            }
        except Exception:
            return {
                "path": str(SCRATCH_ROOT),
                "total_bytes": 0,
                "used_bytes": 0,
                "free_bytes": 0,
            }

    def get_scratch_breakdown(self):
        """Return container temp path, filesystem usage, and itemized per-folder scratch breakdown."""
        disk = self.get_scratch_disk_info()
        with self._lock:
            jobs_by_id = {j.get("id"): dict(j) for j in self._jobs}
            active_ids = set(self._active_job_ids) | set(self._active_handles.keys()) | set(self._active_streamers.keys())

        entries = []
        total_alloc = 0
        total_logical = 0
        reclaimable_unused = 0
        reclaimable_all_inactive = 0
        active_count = 0
        paused_count = 0
        orphaned_count = 0

        try:
            SCRATCH_ROOT.mkdir(parents=True, exist_ok=True)
            children = list(SCRATCH_ROOT.iterdir())
        except Exception:
            children = []

        active_statuses = {"streaming", "fetching_metadata", "downloading_temp", "uploading_temp"}
        for child in children:
            folder_name = child.name
            alloc, logical, fcount, mtime = self._measure_path_usage(child)
            job = jobs_by_id.get(folder_name)
            is_active = (folder_name in active_ids) or (job is not None and job.get("status") in active_statuses)
            is_paused = (not is_active) and (job is not None and job.get("status") in ("paused", "queued"))
            if is_active:
                state = "active"
                active_count += 1
            elif is_paused:
                state = "paused"
                paused_count += 1
                reclaimable_all_inactive += alloc
            else:
                state = "orphaned"
                orphaned_count += 1
                reclaimable_unused += alloc
                reclaimable_all_inactive += alloc

            total_alloc += alloc
            total_logical += logical
            mod_iso = datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat() if mtime > 0 else ""
            entries.append({
                "folder": folder_name,
                "job_id": folder_name if job is not None else "",
                "job_name": (job.get("name") or folder_name) if job is not None else f"Orphaned ({folder_name})",
                "job_status": job.get("status", "") if job is not None else "orphaned",
                "transfer_mode": job.get("transfer_mode", "") if job is not None else "",
                "state": state,
                "allocated_bytes": alloc,
                "logical_bytes": logical,
                "file_count": fcount,
                "modified_at": mod_iso,
                "deletable": not is_active,
            })

        state_order = {"orphaned": 0, "paused": 1, "active": 2}
        entries.sort(key=lambda e: (state_order.get(e["state"], 9), -e["allocated_bytes"]))
        return {
            "path": disk["path"],
            "fs_total_bytes": disk["total_bytes"],
            "fs_used_bytes": disk["used_bytes"],
            "fs_free_bytes": disk["free_bytes"],
            "scratch_allocated_bytes": total_alloc,
            "scratch_logical_bytes": total_logical,
            "reclaimable_unused_bytes": reclaimable_unused,
            "reclaimable_all_inactive_bytes": reclaimable_all_inactive,
            "active_count": active_count,
            "paused_count": paused_count,
            "orphaned_count": orphaned_count,
            "entries": entries,
        }

    def clean_scratch(self, mode: str = "unused", folder: str = None, user: str = "admin"):
        """
        Safely remove temp scratch folders inside SCRATCH_ROOT:
        - folder="<name>": delete a single inactive folder
        - mode="unused": delete orphaned/completed/cancelled/error folders only
        - mode="all_inactive": delete unused AND paused resumable temp folders
        Active jobs are strictly protected from deletion.
        """
        root_resolved = SCRATCH_ROOT.resolve()
        snap = self.get_scratch_breakdown()
        targets = []
        if folder:
            clean_name = str(folder).strip()
            if not clean_name or "/" in clean_name or "\\" in clean_name or clean_name in (".", ".."):
                raise ValueError("Invalid temp folder name")
            match = next((e for e in snap["entries"] if e["folder"] == clean_name), None)
            if not match:
                return {"ok": True, "removed_count": 0, "reclaimed_bytes": 0, "message": "Temp folder already removed.", "scratch": snap}
            if not match["deletable"]:
                raise ValueError("Cannot delete temporary files belonging to an active torrent.")
            targets = [match]
        else:
            clean_mode = (mode or "unused").strip().lower()
            if clean_mode == "all_inactive":
                targets = [e for e in snap["entries"] if e["deletable"]]
            else:
                targets = [e for e in snap["entries"] if e["deletable"] and e["state"] == "orphaned"]

        removed_count = 0
        reclaimed_bytes = 0
        reset_job_ids = []

        for item in targets:
            fname = item["folder"]
            # Re-verify job is not active right before deleting
            with self._lock:
                if fname in self._active_job_ids or fname in self._active_handles or fname in self._active_streamers:
                    continue
                j_ref = self._get_job_ref(fname)
                if j_ref and j_ref.get("status") in ("streaming", "fetching_metadata", "downloading_temp", "uploading_temp"):
                    continue

            candidate = (SCRATCH_ROOT / fname).resolve()
            if candidate.parent != root_resolved:
                continue
            try:
                if candidate.is_dir():
                    shutil.rmtree(candidate, ignore_errors=False)
                elif candidate.exists():
                    candidate.unlink(missing_ok=True)
                removed_count += 1
                reclaimed_bytes += int(item.get("allocated_bytes") or 0)
                if item.get("state") == "paused" and item.get("job_id"):
                    reset_job_ids.append(item["job_id"])
            except Exception:
                continue

        if reset_job_ids:
            with self._lock:
                changed = False
                for jid in reset_job_ids:
                    j_ref = self._get_job_ref(jid)
                    if j_ref and j_ref.get("transfer_mode") == "temp_disk":
                        for f in j_ref.get("files", []):
                            if f.get("status") != "completed":
                                f["downloaded_bytes"] = 0
                        self._recompute_job_totals(j_ref)
                        j_ref["updated_at"] = _now_iso()
                        changed = True
                if changed:
                    self._save_jobs_unlocked()

        after = self.get_scratch_breakdown()
        if removed_count > 0:
            self._log(
                "Torrent Temp Cleaned",
                "change",
                f"Removed {removed_count} temp folder(s), reclaimed {reclaimed_bytes} bytes from {SCRATCH_ROOT}",
                drive="Torrents",
                target=str(SCRATCH_ROOT),
                user=user,
            )
        return {
            "ok": True,
            "removed_count": removed_count,
            "reclaimed_bytes": reclaimed_bytes,
            "scratch": after,
        }

    def set_activity_logger(self, logger_fn):
        self._activity_logger = logger_fn

    def _log(self, action, category, details, drive="Torrents", target="", user="admin"):
        if callable(self._activity_logger):
            try:
                self._activity_logger(action, category, details, drive=drive, target=target, user=user)
            except Exception:
                pass

    @staticmethod
    def _as_bool(val, default=False):
        if isinstance(val, bool):
            return val
        if isinstance(val, (int, float)):
            return bool(val)
        if isinstance(val, str):
            low = val.strip().lower()
            if low in ("1", "true", "yes", "on"):
                return True
            if low in ("0", "false", "no", "off"):
                return False
        return bool(default)

    @staticmethod
    def _parse_extra_trackers(raw_text: str):
        out = []
        seen = set()
        for line in str(raw_text or "").replace(",", "\n").splitlines():
            url = line.strip()
            if not url:
                continue
            low = url.lower()
            if not (low.startswith("udp://") or low.startswith("http://") or low.startswith("https://") or low.startswith("wss://") or low.startswith("ws://")):
                continue
            if url not in seen:
                seen.add(url)
                out.append(url)
            if len(out) >= 50:
                break
        return out

    def _load_settings(self):
        if TORRENT_SETTINGS_FILE.exists():
            try:
                raw = json.loads(TORRENT_SETTINGS_FILE.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    needs_save = False
                    # One-time automatic migration from the old 24 MiB / 60-peer defaults to 128 MiB / 200-peer defaults
                    if not raw.get("perf_v2_migrated"):
                        if int(raw.get("window_mb", 24) or 24) <= 24:
                            raw["window_mb"] = 128
                        if int(raw.get("max_connections", 60) or 60) <= 60:
                            raw["max_connections"] = 200
                        if int(raw.get("max_uploads", 4) or 4) <= 4:
                            raw["max_uploads"] = 8
                        if int(raw.get("upload_rate_limit_kbps", 256) or 256) == 256:
                            raw["upload_rate_limit_kbps"] = 512
                        raw["perf_v2_migrated"] = True
                        needs_save = True
                    # One-time v3 speed overhaul migration for Docker/NAS hosts:
                    # - TCP-first (uTP disabled) to stop Docker NAT LEDBAT throttling
                    # - High listen port 51413 instead of commonly throttled 6881
                    # - Unlimited upload cap (0) so ACKs are never choked
                    # - Higher connection ceiling & LAN Local Service Discovery enabled
                    if not raw.get("perf_v3_migrated"):
                        raw["enable_utp"] = False
                        if int(raw.get("listen_port", 6881) or 6881) == 6881:
                            raw["listen_port"] = 51413
                        if int(raw.get("upload_rate_limit_kbps", 512) or 0) == 512:
                            raw["upload_rate_limit_kbps"] = 0
                        if int(raw.get("max_connections", 200) or 200) <= 200:
                            raw["max_connections"] = 300
                        if int(raw.get("max_uploads", 8) or 8) <= 8:
                            raw["max_uploads"] = 12
                        raw["enable_lsd"] = True
                        raw.setdefault("default_transfer_mode", "streaming")
                        raw["perf_v3_migrated"] = True
                        needs_save = True
                    merged = dict(DEFAULT_SETTINGS)
                    merged.update(raw)
                    self._settings = self._validate_settings(merged, existing=raw)
                    if needs_save:
                        self._save_settings()
                    return
            except Exception:
                pass
        self._settings = dict(DEFAULT_SETTINGS)

    def _validate_settings(self, raw: dict, existing: dict = None):
        prev = existing or {}
        try:
            listen_port = int(raw.get("listen_port", DEFAULT_SETTINGS["listen_port"]))
        except Exception:
            listen_port = DEFAULT_SETTINGS["listen_port"]
        listen_port = max(1024, min(65535, listen_port))

        listen_interface = re.sub(r"[^0-9a-zA-Z._:\-\[\]]+", "", str(raw.get("listen_interface") or "0.0.0.0").strip())[:128]
        if not listen_interface:
            listen_interface = "0.0.0.0"

        try:
            window_mb = int(raw.get("window_mb", DEFAULT_SETTINGS["window_mb"]))
        except Exception:
            window_mb = DEFAULT_SETTINGS["window_mb"]
        window_mb = max(8, min(3072, window_mb))

        try:
            max_active = int(raw.get("max_active_torrents", DEFAULT_SETTINGS["max_active_torrents"]))
        except Exception:
            max_active = DEFAULT_SETTINGS["max_active_torrents"]
        max_active = max(1, min(10, max_active))

        try:
            max_conn = int(raw.get("max_connections", DEFAULT_SETTINGS["max_connections"]))
        except Exception:
            max_conn = DEFAULT_SETTINGS["max_connections"]
        max_conn = max(10, min(1000, max_conn))

        try:
            max_uploads = int(raw.get("max_uploads", DEFAULT_SETTINGS["max_uploads"]))
        except Exception:
            max_uploads = DEFAULT_SETTINGS["max_uploads"]
        max_uploads = max(-1, min(200, max_uploads))

        try:
            dl_limit = int(raw.get("download_rate_limit_kbps", DEFAULT_SETTINGS["download_rate_limit_kbps"]))
        except Exception:
            dl_limit = DEFAULT_SETTINGS["download_rate_limit_kbps"]
        dl_limit = max(0, min(1_000_000, dl_limit))

        try:
            ul_limit = int(raw.get("upload_rate_limit_kbps", DEFAULT_SETTINGS["upload_rate_limit_kbps"]))
        except Exception:
            ul_limit = DEFAULT_SETTINGS["upload_rate_limit_kbps"]
        ul_limit = max(0, min(1_000_000, ul_limit))

        conflict = str(raw.get("default_conflict_action") or "keep_both").strip().lower()
        if conflict not in ("keep_both", "skip", "replace"):
            conflict = "keep_both"

        enc_mode = str(raw.get("encryption_mode") or "enabled").strip().lower()
        if enc_mode not in ("disabled", "enabled", "forced"):
            enc_mode = "enabled"

        proxy_type = str(raw.get("proxy_type") or "none").strip().lower()
        if proxy_type not in ("none", "socks5", "socks4", "http"):
            proxy_type = "none"

        proxy_hostname = re.sub(r"[\s\r\n]+", "", str(raw.get("proxy_hostname") or "").strip())[:255]
        try:
            proxy_port = int(raw.get("proxy_port", DEFAULT_SETTINGS["proxy_port"]))
        except Exception:
            proxy_port = DEFAULT_SETTINGS["proxy_port"]
        proxy_port = max(1, min(65535, proxy_port))

        proxy_username = str(raw.get("proxy_username") or "").strip()[:128]
        if self._as_bool(raw.get("clear_proxy_password"), False):
            proxy_password = ""
        elif "proxy_password" in raw and str(raw.get("proxy_password") or "") != "":
            proxy_password = str(raw.get("proxy_password"))[:256]
        else:
            proxy_password = str(prev.get("proxy_password") or "")

        extra_trackers = "\n".join(self._parse_extra_trackers(raw.get("extra_trackers", "")))
        default_transfer_mode = str(raw.get("default_transfer_mode") or "streaming").strip().lower()
        if default_transfer_mode not in ("streaming", "temp_disk"):
            default_transfer_mode = "streaming"

        return {
            "listen_port": listen_port,
            "listen_interface": listen_interface,
            "window_mb": window_mb,
            "default_transfer_mode": default_transfer_mode,
            "max_active_torrents": max_active,
            "max_connections": max_conn,
            "max_uploads": max_uploads,
            "download_rate_limit_kbps": dl_limit,
            "upload_rate_limit_kbps": ul_limit,
            "default_conflict_action": conflict,
            "enable_dht": self._as_bool(raw.get("enable_dht"), DEFAULT_SETTINGS["enable_dht"]),
            "enable_pex": self._as_bool(raw.get("enable_pex"), DEFAULT_SETTINGS["enable_pex"]),
            "enable_lsd": self._as_bool(raw.get("enable_lsd"), DEFAULT_SETTINGS["enable_lsd"]),
            "enable_upnp": self._as_bool(raw.get("enable_upnp"), DEFAULT_SETTINGS["enable_upnp"]),
            "enable_natpmp": self._as_bool(raw.get("enable_natpmp"), DEFAULT_SETTINGS["enable_natpmp"]),
            "enable_utp": self._as_bool(raw.get("enable_utp"), DEFAULT_SETTINGS["enable_utp"]),
            "encryption_mode": enc_mode,
            "anonymous_mode": self._as_bool(raw.get("anonymous_mode"), DEFAULT_SETTINGS["anonymous_mode"]),
            "extra_trackers": extra_trackers,
            "proxy_type": proxy_type,
            "proxy_hostname": proxy_hostname,
            "proxy_port": proxy_port,
            "proxy_username": proxy_username,
            "proxy_password": proxy_password,
            "proxy_peer_connections": self._as_bool(raw.get("proxy_peer_connections"), DEFAULT_SETTINGS["proxy_peer_connections"]),
            "proxy_tracker_connections": self._as_bool(raw.get("proxy_tracker_connections"), DEFAULT_SETTINGS["proxy_tracker_connections"]),
            "proxy_hostnames": self._as_bool(raw.get("proxy_hostnames"), DEFAULT_SETTINGS["proxy_hostnames"]),
            "force_proxy": self._as_bool(raw.get("force_proxy"), DEFAULT_SETTINGS["force_proxy"]),
            "perf_v2_migrated": True,
            "perf_v3_migrated": True,
        }

    def _save_settings(self):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = TORRENT_SETTINGS_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._settings, indent=2), encoding="utf-8")
        os.replace(tmp, TORRENT_SETTINGS_FILE)

    def get_settings(self):
        if not LIBTORRENT_AVAILABLE:
            _try_import_libtorrent()
        self._drain_session_alerts()
        wg_client = _detect_wireguard_client_info()
        scratch_info = self.get_scratch_disk_info()
        with self._lock:
            out = dict(self._settings)
            out["proxy_password_set"] = bool(out.get("proxy_password"))
            out["proxy_password"] = ""
            out["engine_available"] = LIBTORRENT_AVAILABLE
            out["engine_version"] = str(LIBTORRENT_VERSION or "")
            out["engine_source"] = str(LIBTORRENT_SOURCE or "")
            out["active_torrents_count"] = len(self._active_job_ids)
            out["wg_client_available"] = wg_client["available"]
            out["wg_client_version"] = wg_client["version_summary"]
            out["wg_enabled"] = bool(self._wg_state.get("enabled", False))
            out["wg_active_profile_id"] = str(self._wg_state.get("active_profile_id") or "")
            out["wg_tunnel_state"] = self._wg_runtime_status
            out["wg_tunnel_mode"] = self._wg_runtime_mode
            out["wg_status_message"] = self._wg_runtime_message
            active_prof = self._get_wg_profile_unlocked(out["wg_active_profile_id"])
            out["wg_active_profile_name"] = active_prof["name"] if active_prof else ""
            out["wg_active_endpoint"] = active_prof["endpoint"] if active_prof else ""
            out["wg_active_address"] = active_prof["address"] if active_prof else ""
            out["scratch_disk"] = scratch_info
            out["nat_status"] = dict(self._nat_status)
            return out

    def update_settings(self, updates: dict, user="admin"):
        with self._lock:
            prev = dict(self._settings)
            merged = dict(self._settings)
            merged.update(updates or {})
            self._settings = self._validate_settings(merged, existing=prev)
            self._save_settings()
            if self._session is not None:
                self._apply_session_settings(self._session)
            new_win_bytes = int(self._settings["window_mb"]) * 1024 * 1024
            active_streamers = list(self._active_streamers.values())
            for j in self._jobs:
                if "stats" in j:
                    j["stats"]["window_cap_bytes"] = new_win_bytes
            self._save_jobs_unlocked()

        for streamer in active_streamers:
            try:
                streamer.update_window_bytes(new_win_bytes)
            except Exception:
                pass
        # Wake worker loop in case max_active_torrents was increased
        self._wake_event.set()

        proxy_desc = (
            f", proxy {self._settings['proxy_type'].upper()}://{self._settings['proxy_hostname']}:{self._settings['proxy_port']}"
            if self._settings["proxy_type"] != "none" and self._settings["proxy_hostname"]
            else ""
        )
        self._log(
            "Torrent Settings Updated",
            "change",
            (
                f"Port {self._settings['listen_port']}, window {self._settings['window_mb']} MiB, "
                f"max active {self._settings['max_active_torrents']}, "
                f"DL {self._settings['download_rate_limit_kbps']} KB/s, UL {self._settings['upload_rate_limit_kbps']} KB/s, "
                f"enc {self._settings['encryption_mode']}{proxy_desc}"
            ),
            drive="Torrents",
            target="Engine Settings",
            user=user,
        )
        return self.get_settings()

    def install_engine(self, user="admin", force_upgrade: bool = False):
        """
        Install or upgrade libtorrent at runtime inside the running Docker container,
        prioritizing the latest prebuilt binary wheel from PyPI (`pip install --upgrade --prefer-binary libtorrent`).
        """
        with self._install_lock:
            prev_version = str(LIBTORRENT_VERSION or "")
            if not force_upgrade and _try_import_libtorrent():
                return {
                    "ok": True,
                    "already_installed": True,
                    "engine_available": True,
                    "engine_version": str(LIBTORRENT_VERSION or ""),
                    "engine_source": str(LIBTORRENT_SOURCE or ""),
                    "method": "existing",
                    "message": f"libtorrent {LIBTORRENT_VERSION} ({LIBTORRENT_SOURCE or 'installed'}) is already active.",
                }

            logs = []
            # 1) Always try latest prebuilt binary wheel from PyPI first
            try:
                pip_cmd = [
                    sys.executable, "-m", "pip", "install",
                    "--no-cache-dir", "--upgrade", "--prefer-binary", "libtorrent",
                ]
                res = subprocess.run(
                    pip_cmd,
                    capture_output=True,
                    text=True,
                    timeout=240,
                    shell=False,
                )
                snippet = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()[-1400:]
                logs.append(f"[pip] exit={res.returncode}\n{snippet}")
                if _try_import_libtorrent(force_reload=True):
                    action_lbl = "Upgraded" if (force_upgrade and prev_version) else "Installed"
                    ver_note = (
                        f"{prev_version} → {LIBTORRENT_VERSION}"
                        if (prev_version and prev_version != LIBTORRENT_VERSION)
                        else str(LIBTORRENT_VERSION)
                    )
                    self._log(
                        f"Torrent Engine {action_lbl}",
                        "change" if force_upgrade else "add",
                        f"{action_lbl} libtorrent ({ver_note}) via PyPI binary wheel",
                        drive="Torrents",
                        target="libtorrent",
                        user=user,
                    )
                    self._wake_event.set()
                    return {
                        "ok": True,
                        "already_installed": False,
                        "engine_available": True,
                        "engine_version": str(LIBTORRENT_VERSION or ""),
                        "engine_source": str(LIBTORRENT_SOURCE or "PyPI wheel"),
                        "method": "pip",
                        "message": f"Successfully installed latest PyPI libtorrent wheel: v{LIBTORRENT_VERSION} ({LIBTORRENT_SOURCE}).",
                        "details": snippet,
                    }
            except Exception as exc:
                logs.append(f"[pip] exception: {exc}")

            # 2) Fallback: Debian/Ubuntu apt-get python3-libtorrent + low-priority .pth bridge
            if shutil.which("apt-get"):
                env = dict(os.environ)
                env["DEBIAN_FRONTEND"] = "noninteractive"
                try:
                    upd = subprocess.run(
                        ["apt-get", "update"],
                        capture_output=True,
                        text=True,
                        timeout=180,
                        shell=False,
                        env=env,
                    )
                    inst = subprocess.run(
                        ["apt-get", "install", "-y", "--no-install-recommends", "python3-libtorrent"],
                        capture_output=True,
                        text=True,
                        timeout=240,
                        shell=False,
                        env=env,
                    )
                    snippet = ((upd.stderr or "") + "\n" + (inst.stdout or "") + "\n" + (inst.stderr or "")).strip()[-1200:]
                    logs.append(f"[apt] exit={inst.returncode}\n{snippet}")
                    try:
                        sp_dirs = site.getsitepackages()
                        if sp_dirs and os.path.isdir("/usr/lib/python3/dist-packages"):
                            pth = Path(sp_dirs[0]) / "zz_debian_dist_packages.pth"
                            pth.write_text("/usr/lib/python3/dist-packages\n", encoding="utf-8")
                    except Exception:
                        pass
                    if _try_import_libtorrent(force_reload=True):
                        self._log(
                            "Torrent Engine Installed",
                            "add",
                            f"Installed python3-libtorrent {LIBTORRENT_VERSION} via apt-get",
                            drive="Torrents",
                            target="libtorrent",
                            user=user,
                        )
                        self._wake_event.set()
                        return {
                            "ok": True,
                            "already_installed": False,
                            "engine_available": True,
                            "engine_version": str(LIBTORRENT_VERSION or ""),
                            "engine_source": str(LIBTORRENT_SOURCE or "Debian apt"),
                            "method": "apt",
                            "message": f"Installed python3-libtorrent {LIBTORRENT_VERSION} via apt.",
                            "details": snippet,
                        }
                except Exception as exc:
                    logs.append(f"[apt] exception: {exc}")

            detail = "\n\n".join(logs)[-1500:]
            self._log(
                "Torrent Engine Install Failed",
                "change",
                "Runtime libtorrent install/upgrade failed",
                drive="Torrents",
                target="libtorrent",
                user=user,
            )
            return {
                "ok": False,
                "engine_available": LIBTORRENT_AVAILABLE,
                "engine_version": str(LIBTORRENT_VERSION or ""),
                "engine_source": str(LIBTORRENT_SOURCE or ""),
                "method": "none",
                "message": "Could not install or upgrade libtorrent at runtime. Rebuild the Docker image (`docker compose build --no-cache`) to bundle the latest PyPI wheel.",
                "details": detail,
            }

    # ── WireGuard VPN (Torrent Traffic Only) Management ──────────────────────────
    def _load_wireguard_state(self):
        if TORRENT_WG_FILE.exists():
            try:
                raw = json.loads(TORRENT_WG_FILE.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    profiles = []
                    for item in (raw.get("profiles") or []):
                        if not isinstance(item, dict) or not item.get("raw_conf"):
                            continue
                        try:
                            parsed = parse_wireguard_conf(
                                item["raw_conf"],
                                name=item.get("name", ""),
                                filename=item.get("filename", ""),
                            )
                            parsed["id"] = str(item.get("id") or f"wg_{secrets.token_hex(6)}")
                            parsed["created_at"] = str(item.get("created_at") or _now_iso())
                            parsed["updated_at"] = str(item.get("updated_at") or _now_iso())
                            profiles.append(parsed)
                        except Exception:
                            continue
                    active_id = str(raw.get("active_profile_id") or "")
                    if profiles and not any(p["id"] == active_id for p in profiles):
                        active_id = profiles[0]["id"]
                    self._wg_state = {
                        "enabled": bool(raw.get("enabled", False)),
                        "active_profile_id": active_id,
                        "profiles": profiles,
                    }
                    if self._wg_state["enabled"] and active_id:
                        try:
                            self._start_wireguard_tunnel_unlocked(active_id)
                        except Exception as exc:
                            self._wg_state["enabled"] = False
                            self._wg_runtime_status = "error"
                            self._wg_runtime_message = str(exc)
                            self._save_wireguard_state_unlocked()
                    return
            except Exception:
                pass

        # First-run seed: preload the user's attached ca2117.conf template so it is immediately ready in the list
        seed_profiles = []
        try:
            parsed = parse_wireguard_conf(
                SAMPLE_WG_CONF_TEMPLATE,
                name="ca2117 (187.15.155.152:51820)",
                filename="ca2117.conf",
            )
            parsed["id"] = "wg_ca2117"
            parsed["created_at"] = _now_iso()
            parsed["updated_at"] = _now_iso()
            seed_profiles.append(parsed)
        except Exception:
            pass

        self._wg_state = {
            "enabled": False,
            "active_profile_id": seed_profiles[0]["id"] if seed_profiles else "",
            "profiles": seed_profiles,
        }
        self._save_wireguard_state_unlocked()

    def _save_wireguard_state_unlocked(self):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        serializable = {
            "enabled": bool(self._wg_state.get("enabled", False)),
            "active_profile_id": str(self._wg_state.get("active_profile_id") or ""),
            "profiles": [
                {
                    "id": p["id"],
                    "name": p["name"],
                    "filename": p["filename"],
                    "raw_conf": p["raw_conf"],
                    "created_at": p.get("created_at") or _now_iso(),
                    "updated_at": p.get("updated_at") or _now_iso(),
                }
                for p in (self._wg_state.get("profiles") or [])
            ],
        }
        tmp = TORRENT_WG_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(serializable, indent=2), encoding="utf-8")
        os.replace(tmp, TORRENT_WG_FILE)

    def _get_wg_profile_unlocked(self, profile_id: str):
        if not profile_id:
            return None
        for p in (self._wg_state.get("profiles") or []):
            if p["id"] == profile_id:
                return p
        return None

    @staticmethod
    def _public_wg_profile(p: dict, include_raw: bool = False) -> dict:
        out = {
            "id": p["id"],
            "name": p["name"],
            "filename": p["filename"],
            "address": p["address"],
            "ipv4": p["ipv4"],
            "dns": p["dns"],
            "mtu": p["mtu"],
            "listen_port": p["listen_port"],
            "endpoint": p["endpoint"],
            "endpoint_host": p["endpoint_host"],
            "endpoint_port": p["endpoint_port"],
            "public_key_preview": p["public_key_preview"],
            "allowed_ips": p["allowed_ips"],
            "allowed_ips_count": p["allowed_ips_count"],
            "persistent_keepalive": p["persistent_keepalive"],
            "keys_valid": p["keys_valid"],
            "key_warning": p["key_warning"],
            "masked_conf": p["masked_conf"],
            "created_at": p.get("created_at") or "",
            "updated_at": p.get("updated_at") or "",
        }
        if include_raw:
            out["raw_conf"] = p["raw_conf"]
        return out

    def get_wireguard_state(self) -> dict:
        client = _detect_wireguard_client_info()
        with self._lock:
            active_id = str(self._wg_state.get("active_profile_id") or "")
            active_prof = self._get_wg_profile_unlocked(active_id)
            return {
                "enabled": bool(self._wg_state.get("enabled", False)),
                "active_profile_id": active_id,
                "active_profile_name": active_prof["name"] if active_prof else "",
                "active_endpoint": active_prof["endpoint"] if active_prof else "",
                "active_address": active_prof["address"] if active_prof else "",
                "tunnel_state": self._wg_runtime_status,
                "tunnel_mode": self._wg_runtime_mode,
                "status_message": self._wg_runtime_message,
                "client_available": client["available"],
                "client_version": client["version_summary"],
                "wireproxy_version": client["wireproxy_version"],
                "wg_version": client["wg_version"],
                "profiles": [self._public_wg_profile(p, include_raw=False) for p in (self._wg_state.get("profiles") or [])],
            }

    def get_wireguard_profile_detail(self, profile_id: str) -> dict:
        with self._lock:
            prof = self._get_wg_profile_unlocked(profile_id)
            if not prof:
                raise KeyError("WireGuard profile not found")
            return self._public_wg_profile(prof, include_raw=True)

    def save_wireguard_profile(
        self,
        conf_text: str,
        name: str = "",
        filename: str = "",
        profile_id: str = "",
        activate: bool = False,
        user: str = "admin",
    ) -> dict:
        parsed = parse_wireguard_conf(conf_text, name=name, filename=filename)
        now = _now_iso()
        with self._lock:
            existing = self._get_wg_profile_unlocked(profile_id) if profile_id else None
            if existing:
                parsed["id"] = existing["id"]
                parsed["created_at"] = existing.get("created_at") or now
                parsed["updated_at"] = now
                idx = next(i for i, p in enumerate(self._wg_state["profiles"]) if p["id"] == existing["id"])
                self._wg_state["profiles"][idx] = parsed
                action_title = "WireGuard Profile Updated"
            else:
                parsed["id"] = f"wg_{secrets.token_hex(6)}"
                parsed["created_at"] = now
                parsed["updated_at"] = now
                self._wg_state["profiles"].append(parsed)
                if not self._wg_state.get("active_profile_id"):
                    self._wg_state["active_profile_id"] = parsed["id"]
                action_title = "WireGuard Profile Added"

            if activate:
                self._wg_state["active_profile_id"] = parsed["id"]

            # If this profile is the currently active profile and WireGuard is enabled, hot-reload the tunnel
            is_active_prof = self._wg_state.get("active_profile_id") == parsed["id"]
            if self._wg_state.get("enabled") and is_active_prof:
                if parsed["keys_valid"]:
                    self._start_wireguard_tunnel_unlocked(parsed["id"])
                    if self._session is not None:
                        self._apply_session_settings(self._session)
                else:
                    self._stop_wireguard_tunnel_unlocked()
                    self._wg_state["enabled"] = False
                    self._wg_runtime_status = "disabled"
                    self._wg_runtime_message = f"Disabled: {parsed['key_warning']}"
                    if self._session is not None:
                        self._apply_session_settings(self._session)

            self._save_wireguard_state_unlocked()

        self._log(
            action_title,
            "change" if existing else "add",
            f"{parsed['name']} · Endpoint {parsed['endpoint']} · Address {parsed['address']}",
            drive="Torrents",
            target=parsed["name"],
            user=user,
        )
        return self.get_wireguard_state()

    def delete_wireguard_profile(self, profile_id: str, user: str = "admin") -> dict:
        with self._lock:
            prof = self._get_wg_profile_unlocked(profile_id)
            if not prof:
                raise KeyError("WireGuard profile not found")
            was_active = self._wg_state.get("active_profile_id") == profile_id
            self._wg_state["profiles"] = [p for p in self._wg_state["profiles"] if p["id"] != profile_id]

            if was_active:
                if self._wg_state.get("enabled"):
                    self._stop_wireguard_tunnel_unlocked()
                    self._wg_state["enabled"] = False
                    self._wg_runtime_status = "disabled"
                    self._wg_runtime_message = "WireGuard VPN disabled (active profile was removed)"
                    if self._session is not None:
                        self._apply_session_settings(self._session)
                self._wg_state["active_profile_id"] = (
                    self._wg_state["profiles"][0]["id"] if self._wg_state["profiles"] else ""
                )
            self._save_wireguard_state_unlocked()

        self._log(
            "WireGuard Profile Removed",
            "delete",
            f"Removed WireGuard profile {prof['name']} ({prof['endpoint']})",
            drive="Torrents",
            target=prof["name"],
            user=user,
        )
        return self.get_wireguard_state()

    def _stop_wireguard_tunnel_unlocked(self):
        # 1) Stop userspace wireproxy daemon if running
        if self._wg_proc is not None:
            try:
                self._wg_proc.terminate()
                self._wg_proc.wait(timeout=3)
            except Exception:
                try:
                    self._wg_proc.kill()
                except Exception:
                    pass
            self._wg_proc = None

        if getattr(self, "_wg_log_fp", None) is not None:
            try:
                self._wg_log_fp.close()
            except Exception:
                pass
            self._wg_log_fp = None

        # 2) Clean up kernel wg-torrent interface and policy routing rules if present
        ip_bin = shutil.which("ip") or "/sbin/ip"
        if os.path.isfile(ip_bin) or shutil.which("ip"):
            for prio in (WG_POLICY_LOCAL_PRIO, WG_POLICY_PRIO):
                for _ in range(3):
                    try:
                        r = subprocess.run([ip_bin, "rule", "del", "priority", prio], capture_output=True, timeout=2, shell=False)
                        if r.returncode != 0:
                            break
                    except Exception:
                        break
            try:
                subprocess.run([ip_bin, "route", "flush", "table", WG_POLICY_TABLE], capture_output=True, timeout=3, shell=False)
            except Exception:
                pass
            try:
                subprocess.run([ip_bin, "link", "del", "dev", WG_KERNEL_IFACE], capture_output=True, timeout=3, shell=False)
            except Exception:
                pass

        for tmp_path in ("/tmp/sagedrive_wg_proxy.conf", "/tmp/sagedrive_wg_kernel.conf"):
            try:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
            except Exception:
                pass

        self._wg_runtime_mode = ""
        self._wg_active_ipv4 = ""

    @staticmethod
    def _probe_socks5_tunnel(socks_port: int, target_ip: str = "1.1.1.1", target_port: int = 80, timeout: float = 3.5) -> bool:
        """
        Pre-warm the WireGuard handshake through wireproxy's local SOCKS5 listener by issuing
        a real SOCKS5 TCP CONNECT request through the tunnel.
        """
        try:
            with socket.create_connection(("127.0.0.1", socks_port), timeout=timeout) as s:
                s.settimeout(timeout)
                s.sendall(b"\x05\x01\x00")
                greeting = s.recv(2)
                if len(greeting) < 2 or greeting[0] != 0x05 or greeting[1] != 0x00:
                    return False
                req = b"\x05\x01\x00\x01" + socket.inet_aton(target_ip) + int(target_port).to_bytes(2, "big")
                s.sendall(req)
                resp = s.recv(10)
                return len(resp) >= 2 and resp[0] == 0x05 and resp[1] == 0x00
        except Exception:
            return False

    def _start_wireguard_tunnel_unlocked(self, profile_id: str):
        prof = self._get_wg_profile_unlocked(profile_id)
        if not prof:
            raise ValueError("Select a WireGuard profile before enabling the VPN")
        if not prof.get("keys_valid"):
            raise ValueError(
                f"Profile '{prof['name']}' contains placeholder keys ({prof.get('key_warning') or 'invalid base64 key'}). "
                "Click Edit on the profile to paste your actual 44-character base64 WireGuard PrivateKey and PublicKey."
            )

        self._stop_wireguard_tunnel_unlocked()
        client = _detect_wireguard_client_info()
        errors = []
        has_ipv6_addr = ":" in str(prof.get("address") or "")

        # 1) Try Kernel WireGuard Interface (wg-torrent) first when container has NET_ADMIN:
        #    Supports full native UDP (DHT, UDP trackers, uTP) + TCP strictly for sockets bound to prof['ipv4'].
        ip_bin = shutil.which("ip") or ("/sbin/ip" if os.path.isfile("/sbin/ip") else "")
        if client["wg_bin"] and ip_bin and prof.get("ipv4"):
            try:
                wg_lines = [
                    "[Interface]",
                    f"PrivateKey = {prof['private_key']}",
                ]
                if prof.get("listen_port"):
                    wg_lines.append(f"ListenPort = {prof['listen_port']}")
                wg_lines.extend([
                    "",
                    "[Peer]",
                    f"PublicKey = {prof['public_key']}",
                ])
                if prof.get("preshared_key"):
                    wg_lines.append(f"PresharedKey = {prof['preshared_key']}")
                wg_lines.extend([
                    f"Endpoint = {prof['endpoint']}",
                    "AllowedIPs = 0.0.0.0/0",
                    f"PersistentKeepalive = {prof.get('persistent_keepalive') or 25}",
                    "",
                ])
                wg_conf_path = Path("/tmp/sagedrive_wg_kernel.conf")
                wg_conf_path.write_text("\n".join(wg_lines), encoding="utf-8")
                os.chmod(wg_conf_path, 0o600)

                subprocess.run([ip_bin, "link", "del", "dev", WG_KERNEL_IFACE], capture_output=True, timeout=3, shell=False)
                r_add = subprocess.run(
                    [ip_bin, "link", "add", "dev", WG_KERNEL_IFACE, "type", "wireguard"],
                    capture_output=True, text=True, timeout=5, shell=False,
                )
                if r_add.returncode != 0:
                    raise RuntimeError((r_add.stderr or r_add.stdout or "ip link add wireguard failed").strip())

                r_set = subprocess.run(
                    [client["wg_bin"], "setconf", WG_KERNEL_IFACE, str(wg_conf_path)],
                    capture_output=True, text=True, timeout=5, shell=False,
                )
                if r_set.returncode != 0:
                    raise RuntimeError((r_set.stderr or r_set.stdout or "wg setconf failed").strip())

                for addr_item in [a.strip() for a in prof["address"].split(",") if a.strip()]:
                    if ":" not in addr_item:
                        subprocess.run(
                            [ip_bin, "address", "add", addr_item, "dev", WG_KERNEL_IFACE],
                            capture_output=True, text=True, timeout=4, shell=False,
                        )
                mtu_val = str(prof.get("mtu") or 1420)
                subprocess.run(
                    [ip_bin, "link", "set", "mtu", mtu_val, "up", "dev", WG_KERNEL_IFACE],
                    capture_output=True, text=True, timeout=4, shell=False,
                )

                # Disable strict reverse-path filtering so incoming VPN packets on wg-torrent are not dropped
                for sysctl_path, val in (
                    ("/proc/sys/net/ipv4/conf/all/rp_filter", "0"),
                    ("/proc/sys/net/ipv4/conf/default/rp_filter", "0"),
                    (f"/proc/sys/net/ipv4/conf/{WG_KERNEL_IFACE}/rp_filter", "0"),
                    ("/proc/sys/net/ipv4/conf/all/src_valid_mark", "1"),
                ):
                    try:
                        if os.path.exists(sysctl_path):
                            Path(sysctl_path).write_text(val, encoding="utf-8")
                    except Exception:
                        pass

                # Policy route ONLY traffic originating from the WireGuard interface IP
                subprocess.run(
                    [ip_bin, "route", "replace", "default", "dev", WG_KERNEL_IFACE, "table", WG_POLICY_TABLE],
                    capture_output=True, text=True, timeout=4, shell=False,
                )
                subprocess.run(
                    [ip_bin, "rule", "add", "from", f"{prof['ipv4']}/32", "table", "main", "suppress_prefixlength", "0", "priority", WG_POLICY_LOCAL_PRIO],
                    capture_output=True, text=True, timeout=4, shell=False,
                )
                r_rule = subprocess.run(
                    [ip_bin, "rule", "add", "from", f"{prof['ipv4']}/32", "table", WG_POLICY_TABLE, "priority", WG_POLICY_PRIO],
                    capture_output=True, text=True, timeout=4, shell=False,
                )
                if r_rule.returncode != 0:
                    raise RuntimeError((r_rule.stderr or r_rule.stdout or "ip rule add failed").strip())

                # Verify that a socket bound to prof['ipv4'] can actually complete a handshake & connect through wg-torrent
                probe_ok = False
                for probe_target in (("1.1.1.1", 80), ("1.1.1.1", 443), ("8.8.8.8", 53)):
                    try:
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(2.5)
                        s.bind((prof["ipv4"], 0))
                        s.connect(probe_target)
                        s.close()
                        probe_ok = True
                        break
                    except Exception:
                        try:
                            s.close()
                        except Exception:
                            pass
                if not probe_ok:
                    raise RuntimeError(f"Kernel interface {WG_KERNEL_IFACE} could not reach internet from {prof['ipv4']} (falling back to userspace tunnel)")

                self._wg_runtime_mode = "kernel-wg"
                self._wg_runtime_status = "connected"
                self._wg_active_ipv4 = prof["ipv4"]
                self._wg_runtime_message = (
                    f"Connected to {prof['name']} ({prof['endpoint']}) · "
                    f"Kernel Interface {WG_KERNEL_IFACE} ({prof['ipv4']} · Full TCP+UDP Torrent-Only Policy Route)"
                )
                return
            except Exception as exc:
                self._stop_wireguard_tunnel_unlocked()
                errors.append(f"kernel-wg: {exc}")

        # 2) Userspace WireGuard Tunnel (wireproxy -> 127.0.0.1:25344 SOCKS5 strictly for libtorrent)
        if client["wireproxy_bin"]:
            try:
                dns_tokens = [d.strip() for d in str(prof.get("dns") or "").split(",") if d.strip()]
                for fb_dns in ("1.1.1.1", "8.8.8.8"):
                    if fb_dns not in dns_tokens:
                        dns_tokens.append(fb_dns)
                dns_str = ", ".join(dns_tokens)
                first_dns_ip = next((d for d in dns_tokens if ":" not in d), "1.1.1.1")

                wp_lines = [
                    "[Interface]",
                    f"PrivateKey = {prof['private_key']}",
                    f"Address = {prof['address']}",
                    f"DNS = {dns_str}",
                    f"MTU = {prof.get('mtu') or 1380}",
                    "",
                    "[Peer]",
                    f"PublicKey = {prof['public_key']}",
                ]
                if prof.get("preshared_key"):
                    wp_lines.append(f"PresharedKey = {prof['preshared_key']}")
                allowed_str = "0.0.0.0/0, ::/0" if has_ipv6_addr else "0.0.0.0/0"
                wp_lines.extend([
                    f"Endpoint = {prof['endpoint']}",
                    f"AllowedIPs = {allowed_str}",
                    f"PersistentKeepalive = {prof.get('persistent_keepalive') or 25}",
                    "",
                    "[Socks5]",
                    f"BindAddress = 127.0.0.1:{WG_LOCAL_SOCKS_PORT}",
                    "",
                ])
                wp_conf_path = Path("/tmp/sagedrive_wg_proxy.conf")
                wp_conf_path.write_text("\n".join(wp_lines), encoding="utf-8")
                os.chmod(wp_conf_path, 0o600)

                chk = subprocess.run(
                    [client["wireproxy_bin"], "-n", "-c", str(wp_conf_path)],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    shell=False,
                )
                if chk.returncode != 0:
                    raise RuntimeError((chk.stderr or chk.stdout or "Invalid wireproxy configuration").strip())

                # CRITICAL: Run wireproxy with -s (silent) and redirect output to a log file
                # (never an unread subprocess.PIPE, which deadlocks once the 64 KiB pipe buffer fills!).
                log_fp = open("/tmp/sagedrive_wireproxy.log", "w", encoding="utf-8")
                self._wg_log_fp = log_fp
                proc = subprocess.Popen(
                    [client["wireproxy_bin"], "-s", "-c", str(wp_conf_path)],
                    stdout=log_fp,
                    stderr=log_fp,
                    text=True,
                )
                # Wait briefly for local SOCKS5 bind on 127.0.0.1:25344
                bound = False
                for _ in range(15):
                    if proc.poll() is not None:
                        break
                    try:
                        with socket.create_connection(("127.0.0.1", WG_LOCAL_SOCKS_PORT), timeout=0.15):
                            bound = True
                            break
                    except Exception:
                        time.sleep(0.1)

                if proc.poll() is None and bound:
                    # Pre-warm the WireGuard peer handshake through the SOCKS5 tunnel so libtorrent starts hot
                    handshake_ok = (
                        self._probe_socks5_tunnel(WG_LOCAL_SOCKS_PORT, "1.1.1.1", 80, timeout=3.0)
                        or self._probe_socks5_tunnel(WG_LOCAL_SOCKS_PORT, first_dns_ip, 53, timeout=2.5)
                    )
                    self._wg_proc = proc
                    self._wg_runtime_mode = "wireproxy"
                    self._wg_runtime_status = "connected"
                    self._wg_active_ipv4 = prof["ipv4"]
                    hs_note = "Handshake Verified" if handshake_ok else "Tunnel Listening (Verify VPN Key/Endpoint if Peers Stay 0)"
                    self._wg_runtime_message = (
                        f"Connected to {prof['name']} ({prof['endpoint']}) · "
                        f"Torrent-Only WireGuard Tunnel (127.0.0.1:{WG_LOCAL_SOCKS_PORT} · {hs_note})"
                    )
                    return
                else:
                    try:
                        proc.terminate()
                        proc.wait(timeout=2)
                    except Exception:
                        pass
                    try:
                        log_fp.flush()
                        err_out = Path("/tmp/sagedrive_wireproxy.log").read_text(encoding="utf-8", errors="replace")
                    except Exception:
                        err_out = ""
                    errors.append(f"wireproxy: {(err_out or 'exited before binding').strip()[-300:]}")
            except Exception as exc:
                errors.append(f"wireproxy: {exc}")

        # 3) If running inside a restricted cloud preview sandbox (gVisor EOPNOTSUPP), keep profile enabled in standby
        combined_err = " | ".join(errors)
        if "operation not supported" in combined_err.lower() or "operation not permitted" in combined_err.lower():
            self._wg_runtime_mode = "standby"
            self._wg_runtime_status = "standby_sandbox"
            self._wg_active_ipv4 = prof["ipv4"]
            self._wg_runtime_message = (
                f"Enabled for {prof['name']} ({prof['endpoint']} · {prof['address']}). "
                "Note: Current preview sandbox restricts raw UDP tunnel sockets; tunnel activates automatically in your Docker Linux container."
            )
            return

        if not client["available"]:
            raise RuntimeError(
                "WireGuard client is not installed. Click 'Update Latest WireGuard Client' in Settings → Torrents."
            )
        raise RuntimeError(f"Failed to start WireGuard tunnel: {combined_err or 'unknown error'}")

    def toggle_wireguard(self, enabled: bool, profile_id: str = "", user: str = "admin") -> dict:
        with self._lock:
            if profile_id:
                prof = self._get_wg_profile_unlocked(profile_id)
                if not prof:
                    raise KeyError("Selected WireGuard profile not found")
                self._wg_state["active_profile_id"] = profile_id

            active_id = str(self._wg_state.get("active_profile_id") or "")
            active_prof = self._get_wg_profile_unlocked(active_id)

            if enabled:
                if not active_prof:
                    raise ValueError("Add or select a WireGuard .conf profile first")
                self._start_wireguard_tunnel_unlocked(active_id)
                self._wg_state["enabled"] = True
                self._save_wireguard_state_unlocked()
                if self._session is not None:
                    self._apply_session_settings(self._session)
                log_action = "Torrent WireGuard VPN Enabled"
                log_detail = f"Activated {active_prof['name']} ({active_prof['endpoint']}) for torrent traffic only"
            else:
                self._stop_wireguard_tunnel_unlocked()
                self._wg_state["enabled"] = False
                self._wg_runtime_status = "disabled"
                self._wg_runtime_message = "WireGuard VPN disabled (torrent traffic uses standard settings)"
                self._save_wireguard_state_unlocked()
                if self._session is not None:
                    self._apply_session_settings(self._session)
                log_action = "Torrent WireGuard VPN Disabled"
                log_detail = "Disabled WireGuard VPN for torrent traffic"

        self._wake_event.set()
        self._log(
            log_action,
            "change",
            log_detail,
            drive="Torrents",
            target=active_prof["name"] if active_prof else "WireGuard VPN",
            user=user,
        )
        return self.get_wireguard_state()

    def install_wireguard_client(self, user: str = "admin", force_upgrade: bool = False) -> dict:
        """
        Install or upgrade the WireGuard client inside the running container:
        1) Latest prebuilt `wireproxy` userspace WireGuard tunnel binary from GitHub Releases
        2) `wireguard-tools` (wg) and `iproute2` (ip) via apt-get if available
        """
        with self._install_lock:
            before = _detect_wireguard_client_info()
            if not force_upgrade and before["wireproxy_version"]:
                return {
                    "ok": True,
                    "already_installed": True,
                    "client_available": True,
                    "client_version": before["version_summary"],
                    "message": f"WireGuard client ({before['version_summary']}) is already installed.",
                }

            logs = []
            machine = platform.machine().lower()
            arch = "arm64" if ("aarch64" in machine or "arm64" in machine) else "amd64"

            # 1) Download latest official wireproxy release binary from GitHub
            for repo in ("pufferffish/wireproxy", "octeep/wireproxy"):
                try:
                    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
                    req = urllib.request.Request(api_url, headers={"User-Agent": "SageDrive/1.0"})
                    with urllib.request.urlopen(req, timeout=20) as resp:
                        release_data = json.loads(resp.read().decode("utf-8"))
                    tag = str(release_data.get("tag_name") or "latest")
                    target_asset = f"wireproxy_linux_{arch}.tar.gz"
                    asset_url = next(
                        (a["browser_download_url"] for a in (release_data.get("assets") or []) if a.get("name") == target_asset),
                        "",
                    )
                    if not asset_url:
                        raise RuntimeError(f"Asset {target_asset} not found in {repo} {tag}")

                    dl_req = urllib.request.Request(asset_url, headers={"User-Agent": "SageDrive/1.0"})
                    with urllib.request.urlopen(dl_req, timeout=45) as dl_resp:
                        tar_bytes = dl_resp.read()

                    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
                        member = next((m for m in tf.getmembers() if os.path.basename(m.name) == "wireproxy"), None)
                        if not member:
                            raise RuntimeError("wireproxy binary not found in release archive")
                        bin_data = tf.extractfile(member).read()

                    dest_path = Path("/usr/local/bin/wireproxy")
                    dest_path.parent.mkdir(parents=True, exist_ok=True)
                    tmp_bin = dest_path.with_suffix(".tmp")
                    tmp_bin.write_bytes(bin_data)
                    os.chmod(tmp_bin, 0o755)
                    os.replace(tmp_bin, dest_path)
                    logs.append(f"[github:{repo}] Installed wireproxy {tag} ({target_asset}) -> /usr/local/bin/wireproxy")
                    break
                except Exception as exc:
                    logs.append(f"[github:{repo}] {exc}")

            # 2) Also install/update wireguard-tools + iproute2 via apt-get if available
            if shutil.which("apt-get") and (force_upgrade or not before["wg_version"]):
                env = dict(os.environ)
                env["DEBIAN_FRONTEND"] = "noninteractive"
                try:
                    subprocess.run(["apt-get", "update"], capture_output=True, text=True, timeout=120, shell=False, env=env)
                    inst = subprocess.run(
                        ["apt-get", "install", "-y", "--no-install-recommends", "wireguard-tools", "iproute2", "ca-certificates"],
                        capture_output=True,
                        text=True,
                        timeout=180,
                        shell=False,
                        env=env,
                    )
                    snippet = ((inst.stdout or "") + "\n" + (inst.stderr or "")).strip()[-800:]
                    logs.append(f"[apt:wireguard-tools] exit={inst.returncode}\n{snippet}")
                except Exception as exc:
                    logs.append(f"[apt:wireguard-tools] {exc}")

            after = _detect_wireguard_client_info()
            # Hot-restart active WireGuard tunnel if currently enabled
            with self._lock:
                if after["available"] and self._wg_state.get("enabled") and self._wg_state.get("active_profile_id"):
                    try:
                        self._start_wireguard_tunnel_unlocked(self._wg_state["active_profile_id"])
                        if self._session is not None:
                            self._apply_session_settings(self._session)
                    except Exception as exc:
                        logs.append(f"[tunnel-reload] {exc}")

            if after["available"]:
                self._log(
                    "WireGuard Client Updated" if force_upgrade else "WireGuard Client Installed",
                    "change" if force_upgrade else "add",
                    f"WireGuard client ready: {after['version_summary']}",
                    drive="Torrents",
                    target="WireGuard Client",
                    user=user,
                )
                return {
                    "ok": True,
                    "client_available": True,
                    "client_version": after["version_summary"],
                    "message": f"WireGuard client ready: {after['version_summary']}",
                    "details": "\n".join(logs)[-1500:],
                }

            return {
                "ok": False,
                "client_available": False,
                "client_version": "",
                "message": "Could not install or update WireGuard client inside container.",
                "details": "\n".join(logs)[-1500:],
            }

    def _load_jobs(self):
        if TORRENTS_STATE_FILE.exists():
            try:
                raw = json.loads(TORRENTS_STATE_FILE.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    changed = False
                    for job in raw:
                        if job.get("transfer_mode") not in ("streaming", "temp_disk"):
                            job["transfer_mode"] = "streaming"
                            changed = True
                        if job.get("status") in ("streaming", "fetching_metadata", "downloading_temp", "uploading_temp"):
                            job["status"] = "paused"
                            job["phase"] = "paused"
                            job["stats"]["download_rate"] = 0
                            job["stats"]["upload_rate"] = 0
                            job["stats"]["peers"] = 0
                            job["stats"]["seeds"] = 0
                            job["stats"]["window_bytes"] = 0
                            job["stats"]["buffered_ahead_bytes"] = 0
                            job["stats"]["in_flight_bytes"] = 0
                            changed = True
                    self._jobs = raw
                    if changed:
                        self._save_jobs_unlocked()
                    return
            except Exception:
                pass
        self._jobs = []

    def _save_jobs_unlocked(self):
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = TORRENTS_STATE_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._jobs, indent=2), encoding="utf-8")
        os.replace(tmp, TORRENTS_STATE_FILE)

    def _get_job_ref(self, job_id: str):
        with self._lock:
            for j in self._jobs:
                if j["id"] == job_id:
                    return j
            return None

    def _build_session_settings(self):
        s = self._settings
        iface = s.get("listen_interface") or "0.0.0.0"
        port = int(s.get("listen_port") or 6881)
        if ":" in iface and not iface.startswith("["):
            listen_str = f"[{iface}]:{port}"
        else:
            listen_str = f"{iface}:{port}"

        enc_enum = getattr(lt, "enc_policy", None)
        enc_map = {
            "forced": getattr(enc_enum, "pe_forced", 0) if enc_enum else 0,
            "enabled": getattr(enc_enum, "pe_enabled", 1) if enc_enum else 1,
            "disabled": getattr(enc_enum, "pe_disabled", 2) if enc_enum else 2,
        }
        enc_val = enc_map.get(s.get("encryption_mode", "enabled"), enc_map["enabled"])

        ptype_enum = getattr(lt, "proxy_type_t", None)
        p_none = getattr(ptype_enum, "none", 0) if ptype_enum else 0
        p_socks4 = getattr(ptype_enum, "socks4", 1) if ptype_enum else 1
        p_socks5 = getattr(ptype_enum, "socks5", 2) if ptype_enum else 2
        p_socks5_pw = getattr(ptype_enum, "socks5_pw", 3) if ptype_enum else 3
        p_http = getattr(ptype_enum, "http", 4) if ptype_enum else 4
        p_http_pw = getattr(ptype_enum, "http_pw", 5) if ptype_enum else 5

        ptype_str = s.get("proxy_type", "none")
        phost = (s.get("proxy_hostname") or "").strip()
        puser = s.get("proxy_username") or ""
        ppass = s.get("proxy_password") or ""
        has_auth = bool(puser or ppass)

        if ptype_str == "none" or not phost:
            proxy_type_val = p_none
            phost = ""
            pport = 0
            puser = ""
            ppass = ""
            force_proxy_val = False
        else:
            pport = int(s.get("proxy_port") or 1080)
            if ptype_str == "socks5":
                proxy_type_val = p_socks5_pw if has_auth else p_socks5
            elif ptype_str == "socks4":
                proxy_type_val = p_socks4
            elif ptype_str == "http":
                proxy_type_val = p_http_pw if has_auth else p_http
            else:
                proxy_type_val = p_none
            force_proxy_val = bool(s.get("force_proxy", False))

        utp_enabled = bool(s.get("enable_utp", True))
        max_active = max(1, int(s.get("max_active_torrents") or 2))

        # Check if WireGuard VPN (Torrent-Only) is enabled and overrides torrent routing
        wg_enabled = bool(self._wg_state.get("enabled", False))
        wg_mode = self._wg_runtime_mode
        wg_ipv4 = self._wg_active_ipv4

        effective_dht = bool(s.get("enable_dht", True))
        effective_lsd = bool(s.get("enable_lsd", False))
        effective_upnp = bool(s.get("enable_upnp", True))
        effective_natpmp = bool(s.get("enable_natpmp", True))
        effective_anon = bool(s.get("anonymous_mode", False))
        effective_proxy_peers = bool(s.get("proxy_peer_connections", True))
        effective_proxy_trackers = bool(s.get("proxy_tracker_connections", True))
        effective_proxy_hostnames = bool(s.get("proxy_hostnames", True))
        outgoing_iface = ""

        if wg_enabled and wg_mode == "wireproxy":
            # Route all BitTorrent TCP peer connections (piece downloads, uploads, and magnet metadata)
            # through the local userspace WireGuard SOCKS5 tunnel (127.0.0.1:25344).
            # CRITICAL: wireproxy's SOCKS5 server does not implement SOCKS5 UDP ASSOCIATE (returns 0x07),
            # so uTP must be disabled (forcing all peer transfers over TCP through WireGuard) and
            # proxy_tracker_connections / proxy_hostnames / force_proxy must be False so libtorrent does
            # not trap UDP tracker announces and DHT peer discovery inside an unsupported SOCKS5 UDP socket.
            proxy_type_val = p_socks5
            phost = "127.0.0.1"
            pport = WG_LOCAL_SOCKS_PORT
            puser = ""
            ppass = ""
            force_proxy_val = False
            effective_proxy_peers = True
            effective_proxy_trackers = False
            effective_proxy_hostnames = False
            effective_anon = False
            utp_enabled = False
            effective_lsd = False
            effective_upnp = False
            effective_natpmp = False
            outgoing_iface = ""
        elif wg_enabled and wg_mode == "kernel-wg" and wg_ipv4:
            # Bind libtorrent strictly to the policy-routed wg-torrent interface IP.
            # CRITICAL: anonymous_mode must be False when proxy_type is none, otherwise libtorrent
            # refuses to contact trackers or DHT!
            listen_str = f"{wg_ipv4}:{port}"
            outgoing_iface = wg_ipv4
            proxy_type_val = p_none
            phost = ""
            pport = 0
            puser = ""
            ppass = ""
            force_proxy_val = False
            effective_anon = False
            effective_lsd = False
            effective_upnp = False
            effective_natpmp = False

        return {
            "listen_interfaces": listen_str,
            "outgoing_interfaces": outgoing_iface,
            "enable_dht": effective_dht,
            "enable_lsd": effective_lsd,
            "enable_upnp": effective_upnp,
            "enable_natpmp": effective_natpmp,
            "enable_incoming_utp": utp_enabled,
            "enable_outgoing_utp": utp_enabled,
            "connections_limit": int(s.get("max_connections") or 300),
            "unchoke_slots_limit": int(s.get("max_uploads", 12)),
            "download_rate_limit": int(s.get("download_rate_limit_kbps") or 0) * 1024,
            "upload_rate_limit": int(s.get("upload_rate_limit_kbps") or 0) * 1024,
            # Never choke TCP/uTP protocol ACKs when an upload limit is set
            "rate_limit_ip_overhead": False,
            "rate_limit_utp": False,
            # Container-safe desktop-class libtorrent 2.x pipeline tuning
            "aio_threads": 4,
            "checking_mem_usage": 256,
            "file_pool_size": 64,
            "max_queued_disk_bytes": 32 * 1024 * 1024,
            "send_buffer_watermark": 8 * 1024 * 1024,
            "send_buffer_low_watermark": 512 * 1024,
            "send_buffer_watermark_factor": 150,
            "recv_socket_buffer_size": 0,
            "request_queue_time": 3,
            "max_out_request_queue": 2500,
            "max_allowed_in_request_queue": 3000,
            "whole_pieces_threshold": 20,
            "strict_end_game_mode": False,
            "piece_timeout": 20,
            "request_timeout": 20,
            "allow_multiple_connections_per_ip": True,
            "enable_incoming_tcp": True,
            "enable_outgoing_tcp": True,
            "active_downloads": max(8, max_active * 2),
            "active_seeds": max(4, max_active),
            "active_limit": max(32, max_active * 4),
            "torrent_connect_boost": 80,
            "connection_speed": 60,
            "mixed_mode_algorithm": 0,  # prefer_tcp so uTP never throttles TCP peers
            "prefer_rc4": False,
            "suggest_mode": 1,
            "choking_algorithm": 0,
            "in_enc_policy": enc_val,
            "out_enc_policy": enc_val,
            "anonymous_mode": effective_anon,
            "proxy_type": proxy_type_val,
            "proxy_hostname": phost,
            "proxy_port": pport,
            "proxy_username": puser,
            "proxy_password": ppass,
            "proxy_peer_connections": effective_proxy_peers,
            "proxy_tracker_connections": effective_proxy_trackers,
            "proxy_hostnames": effective_proxy_hostnames,
            "force_proxy": force_proxy_val,
        }

    def _apply_session_settings(self, ses):
        pack = self._build_session_settings()
        try:
            ses.apply_settings(pack)
        except Exception:
            for k, v in pack.items():
                try:
                    ses.apply_settings({k: v})
                except Exception:
                    pass
        try:
            wg_on = bool(self._wg_state.get("enabled", False))
            for h in ses.get_torrents():
                if not h.is_valid():
                    continue
                if wg_on:
                    for tr_url in WG_TCP_FALLBACK_TRACKERS:
                        try:
                            h.add_tracker({"url": tr_url, "tier": 1})
                        except Exception:
                            pass
                try:
                    h.force_reannounce(0, -1, 1)
                except Exception:
                    try:
                        h.force_reannounce()
                    except Exception:
                        pass
                try:
                    h.force_dht_announce()
                except Exception:
                    pass
        except Exception:
            pass

    def _drain_session_alerts(self):
        """Continuously pop libtorrent alerts so the queue never overflows and NAT/perf issues surface in Diagnostics."""
        ses = self._session
        if ses is None:
            return
        try:
            alerts = ses.pop_alerts() or []
        except Exception:
            return
        if not alerts:
            return
        now_iso = _now_iso()
        with self._lock:
            for a in alerts:
                try:
                    atype = type(a).__name__
                    try:
                        msg = str(a.message() or "").strip()
                    except Exception:
                        msg = str(a)
                    if not msg:
                        continue
                    self._nat_status["last_alert_at"] = now_iso
                    low_t = atype.lower()
                    if "listen_succeeded" in low_t:
                        if msg not in self._nat_status["listen_endpoints"]:
                            self._nat_status["listen_endpoints"] = (self._nat_status["listen_endpoints"] + [msg])[-6:]
                        self._nat_status["listen_error"] = ""
                    elif "listen_failed" in low_t:
                        self._nat_status["listen_error"] = msg
                        self._append_alert_unlocked("error", atype, msg, now_iso)
                    elif "portmap_error" in low_t:
                        self._nat_status["portmap_ok"] = False
                        self._nat_status["portmap_message"] = msg
                        self._append_alert_unlocked("warn", atype, msg, now_iso)
                    elif "portmap" in low_t:
                        self._nat_status["portmap_ok"] = True
                        self._nat_status["portmap_message"] = msg
                    elif "performance" in low_t:
                        self._append_alert_unlocked("warn", atype, msg, now_iso)
                    elif "file_error" in low_t or "torrent_error" in low_t:
                        self._append_alert_unlocked("error", atype, msg, now_iso)
                    elif "tracker_error" in low_t:
                        self._append_alert_unlocked("warn", atype, msg, now_iso)
                except Exception:
                    continue

    def _append_alert_unlocked(self, severity: str, alert_type: str, message: str, ts_iso: str):
        if self._alert_log and self._alert_log[0].get("message") == message:
            self._alert_log[0]["ts"] = ts_iso
            self._alert_log[0]["count"] = int(self._alert_log[0].get("count", 1)) + 1
            return
        self._alert_log.appendleft({
            "ts": ts_iso,
            "severity": severity,
            "type": alert_type,
            "message": message[:260],
            "count": 1,
        })

    def _ensure_session(self):
        if not LIBTORRENT_AVAILABLE and not _try_import_libtorrent():
            raise RuntimeError(
                "libtorrent is not installed in this runtime. Click 'Install / Upgrade libtorrent' in Settings → Torrents or rebuild the Docker container."
            )
        if self._session is None:
            cat = lt.alert.category_t
            mask = (
                getattr(cat, "error_notification", 0)
                | getattr(cat, "status_notification", 0)
                | getattr(cat, "performance_warning", 0)
                | getattr(cat, "port_mapping_notification", 0)
                | getattr(cat, "tracker_notification", 0)
            )
            base = {"alert_mask": mask}
            self._session = lt.session(base)
            self._apply_session_settings(self._session)
            if self._settings.get("enable_dht", True):
                try:
                    self._session.add_dht_router("router.bittorrent.com", 6881)
                    self._session.add_dht_router("router.utorrent.com", 6881)
                    self._session.add_dht_router("dht.transmissionbt.com", 6881)
                    self._session.add_dht_router("dht.libtorrent.org", 25401)
                except Exception:
                    pass
        return self._session

    def _start_worker(self):
        if self._worker_started:
            return
        self._worker_started = True
        t = threading.Thread(target=self._worker_loop, name="sagedrive-torrent-scheduler", daemon=True)
        t.start()

    def _recompute_job_totals(self, job: dict):
        selected_files = [f for f in job.get("files", []) if f.get("selected", True)]
        total_sel = sum(int(f.get("size") or 0) for f in selected_files)
        uploaded_sel = sum(min(int(f.get("size") or 0), int(f.get("uploaded_bytes") or 0)) for f in selected_files)
        downloaded_sel = sum(
            min(
                int(f.get("size") or 0),
                int(f.get("downloaded_bytes") if f.get("downloaded_bytes") is not None else f.get("uploaded_bytes") or 0),
            )
            for f in selected_files
        )
        job["stats"]["total_bytes"] = total_sel
        job["stats"]["uploaded_bytes"] = uploaded_sel
        job["stats"]["downloaded_bytes"] = downloaded_sel
        if job.get("status") == "downloading_temp":
            rate = int(job["stats"].get("download_rate") or 0)
            rem = max(0, total_sel - downloaded_sel)
        else:
            rate = int(job["stats"].get("upload_rate") or job["stats"].get("download_rate") or 0)
            rem = max(0, total_sel - uploaded_sel)
        job["stats"]["eta_seconds"] = int(rem / rate) if (rate > 0 and rem > 0) else 0

    def _update_live_stats(self, job_id: str, **kwargs):
        with self._lock:
            job = self._get_job_ref(job_id)
            if not job:
                return
            for k, v in kwargs.items():
                job["stats"][k] = v
            self._recompute_job_totals(job)
            job["updated_at"] = _now_iso()

    def _update_file_progress(self, job_id: str, file_idx: int, uploaded_bytes: int):
        with self._lock:
            job = self._get_job_ref(job_id)
            if not job:
                return
            for f in job.get("files", []):
                if f["index"] == file_idx:
                    f["uploaded_bytes"] = min(int(f["size"]), int(uploaded_bytes))
                    break
            self._recompute_job_totals(job)
            job["updated_at"] = _now_iso()

    def _update_file_download_progress(self, job_id: str, file_idx: int, downloaded_bytes: int):
        with self._lock:
            job = self._get_job_ref(job_id)
            if not job:
                return
            for f in job.get("files", []):
                if f["index"] == file_idx:
                    f["downloaded_bytes"] = min(int(f["size"]), int(downloaded_bytes))
                    break
            self._recompute_job_totals(job)
            job["updated_at"] = _now_iso()

    def inspect_source(self, magnet_uri: str = None, torrent_bytes: bytes = None):
        if torrent_bytes:
            return parse_torrent_bytes(torrent_bytes)
        if magnet_uri:
            return parse_magnet_uri(magnet_uri)
        raise ValueError("Provide either a magnet link or a .torrent file")

    def list_jobs(self):
        with self._lock:
            return [json.loads(json.dumps(j)) for j in self._jobs]

    def get_job(self, job_id: str):
        with self._lock:
            j = self._get_job_ref(job_id)
            return json.loads(json.dumps(j)) if j else None

    def create_job(
        self,
        destination: dict,
        magnet_uri: str = None,
        torrent_bytes: bytes = None,
        selected_indices=None,
        transfer_mode: str = None,
        created_by: str = "admin",
    ):
        provider = str((destination or {}).get("provider") or "").strip().lower()
        if provider not in ("gdrive", "filejump", "smb"):
            raise ValueError("Destination provider must be 'gdrive', 'filejump', or 'smb'")
        account_id = str((destination or {}).get("account_id") or "default").strip() or "default"
        folder_id = str((destination or {}).get("folder_id") or ("/" if provider == "smb" else "root")).strip() or ("/" if provider == "smb" else "root")
        folder_path = str((destination or {}).get("folder_path") or "/").strip() or "/"
        default_acc_name = (
            "Google Drive" if provider == "gdrive"
            else ("FileJump" if provider == "filejump" else "Local SMB NAS")
        )
        account_name = str((destination or {}).get("account_name") or default_acc_name).strip()
        conflict_action = str((destination or {}).get("conflict_action") or self._settings["default_conflict_action"]).strip().lower()
        if conflict_action not in ("keep_both", "skip", "replace"):
            conflict_action = "keep_both"

        mode_val = str(transfer_mode or self._settings.get("default_transfer_mode") or "streaming").strip().lower()
        if mode_val not in ("streaming", "temp_disk"):
            mode_val = "streaming"

        if provider == "gdrive" and not gdrive_manager.is_authenticated(account_id=account_id):
            raise ValueError("Selected Google Drive account is not connected")
        if provider == "filejump" and not filejump_manager.is_authenticated(account_id=account_id):
            raise ValueError("Selected FileJump account is not connected")
        if provider == "smb":
            shares = smb_manager.list_shares()
            if not any(s.get("id") == account_id for s in shares):
                raise ValueError("Selected Local SMB share was not found")

        parsed = self.inspect_source(magnet_uri=magnet_uri, torrent_bytes=torrent_bytes)
        job_id = f"tor_{int(time.time())}_{secrets.token_hex(4)}"

        meta_file_path = ""
        if torrent_bytes:
            TORRENT_META_DIR.mkdir(parents=True, exist_ok=True)
            mf = TORRENT_META_DIR / f"{job_id}.torrent"
            mf.write_bytes(torrent_bytes)
            meta_file_path = str(mf)

        files = parsed.get("files", [])
        for f in files:
            f.setdefault("downloaded_bytes", 0)
        if selected_indices is not None and files:
            sel_set = {int(i) for i in selected_indices}
            for f in files:
                f["selected"] = f["index"] in sel_set
                f["status"] = "queued" if f["selected"] else "skipped"

        now = _now_iso()
        win_cap = int(self._settings["window_mb"]) * 1024 * 1024
        job = {
            "id": job_id,
            "info_hash": parsed["info_hash"],
            "name": parsed["name"],
            "source_type": parsed["source_type"],
            "magnet_uri": parsed.get("magnet_uri", ""),
            "meta_file": meta_file_path,
            "transfer_mode": mode_val,
            "phase": "queued",
            "destination": {
                "provider": provider,
                "account_id": account_id,
                "account_name": account_name,
                "folder_id": folder_id,
                "folder_path": folder_path,
                "conflict_action": conflict_action,
            },
            "status": "queued",
            "metadata_ready": bool(parsed.get("metadata_ready")),
            "error_message": "",
            "active_file": "",
            "stats": {
                "total_bytes": sum(f["size"] for f in files if f.get("selected", True)),
                "downloaded_bytes": 0,
                "uploaded_bytes": 0,
                "download_rate": 0,
                "upload_rate": 0,
                "peer_upload_rate": 0,
                "peers": 0,
                "seeds": 0,
                "tcp_peers": 0,
                "utp_peers": 0,
                "incoming_peers": 0,
                "unchoked_peers": 0,
                "choked_peers": 0,
                "window_bytes": 0,
                "buffered_ahead_bytes": 0,
                "in_flight_bytes": 0,
                "window_cap_bytes": win_cap,
                "eta_seconds": 0,
            },
            "files": files,
            "created_at": now,
            "updated_at": now,
            "completed_at": "",
            "created_by": created_by,
        }

        with self._lock:
            self._jobs.insert(0, job)
            self._save_jobs_unlocked()

        mode_label = "temp-disk staging" if mode_val == "temp_disk" else "bounded stream"
        self._log(
            "Torrent Added",
            "add",
            f"Queued '{job['name']}' → {account_name} ({folder_path}) [{mode_label}]",
            drive=account_name,
            target=job["name"],
            user=created_by,
        )
        self._wake_event.set()
        return self.get_job(job_id)

    def pause_job(self, job_id: str, user="admin"):
        with self._lock:
            job = self._get_job_ref(job_id)
            if not job:
                raise KeyError("Torrent job not found")
            if job["status"] in ("completed",):
                return self.get_job(job_id)
            job["status"] = "paused"
            job["stats"]["download_rate"] = 0
            job["stats"]["upload_rate"] = 0
            job["stats"]["window_bytes"] = 0
            job["stats"]["buffered_ahead_bytes"] = 0
            job["stats"]["in_flight_bytes"] = 0
            job["updated_at"] = _now_iso()
            streamer = self._active_streamers.get(job_id)
            if streamer is not None:
                streamer.request_stop()
            self._save_jobs_unlocked()
        self._log("Torrent Paused", "change", f"Paused torrent '{job['name']}'", drive="Torrents", target=job["name"], user=user)
        self._wake_event.set()
        return self.get_job(job_id)

    def resume_job(self, job_id: str, user="admin"):
        with self._lock:
            job = self._get_job_ref(job_id)
            if not job:
                raise KeyError("Torrent job not found")
            if job["status"] == "completed":
                return self.get_job(job_id)
            job["status"] = "queued"
            job["error_message"] = ""
            for f in job.get("files", []):
                if f.get("selected", True) and f.get("status") in ("error", "paused"):
                    f["status"] = "queued"
                    f["error"] = ""
            job["updated_at"] = _now_iso()
            self._save_jobs_unlocked()
        self._log("Torrent Resumed", "change", f"Resumed torrent '{job['name']}'", drive="Torrents", target=job["name"], user=user)
        self._wake_event.set()
        return self.get_job(job_id)

    def retry_job(self, job_id: str, file_index=None, user="admin"):
        with self._lock:
            job = self._get_job_ref(job_id)
            if not job:
                raise KeyError("Torrent job not found")
            job["status"] = "queued"
            job["error_message"] = ""
            for f in job.get("files", []):
                if file_index is not None and f["index"] != int(file_index):
                    continue
                if f.get("selected", True) and f.get("status") != "completed":
                    f["status"] = "queued"
                    f["error"] = ""
                    if job["destination"]["provider"] in ("filejump", "smb"):
                        f["uploaded_bytes"] = 0
            self._recompute_job_totals(job)
            job["updated_at"] = _now_iso()
            self._save_jobs_unlocked()
        self._log("Torrent Retried", "change", f"Retrying torrent '{job['name']}'", drive="Torrents", target=job["name"], user=user)
        self._wake_event.set()
        return self.get_job(job_id)

    def delete_job(self, job_id: str, user="admin"):
        removed_name = job_id
        meta_file = ""
        with self._lock:
            job = self._get_job_ref(job_id)
            if not job:
                raise KeyError("Torrent job not found")
            removed_name = job.get("name") or job_id
            meta_file = job.get("meta_file") or ""
            job["status"] = "cancelled"
            streamer = self._active_streamers.get(job_id)
            if streamer is not None:
                streamer.request_stop()
            # Cancel any open Google Drive resumable upload sessions cleanly
            for f in job.get("files", []):
                uri = f.get("gdrive_resumable_uri")
                if uri:
                    gdrive_manager.cancel_resumable_upload(uri)
            self._jobs = [j for j in self._jobs if j["id"] != job_id]
            self._save_jobs_unlocked()

        if meta_file:
            try:
                Path(meta_file).unlink(missing_ok=True)
            except Exception:
                pass
        shutil.rmtree(SCRATCH_ROOT / job_id, ignore_errors=True)
        self._log("Torrent Removed", "delete", f"Removed torrent '{removed_name}' and cleared transient buffer", drive="Torrents", target=removed_name, user=user)
        self._wake_event.set()
        return True

    def cancel_all_jobs(self, user="admin") -> int:
        meta_files = []
        job_ids = []
        resumable_uris = []
        with self._lock:
            count = len(self._jobs)
            if count == 0:
                return 0
            for job in self._jobs:
                jid = job["id"]
                job_ids.append(jid)
                if job.get("meta_file"):
                    meta_files.append(job["meta_file"])
                job["status"] = "cancelled"
                streamer = self._active_streamers.get(jid)
                if streamer is not None:
                    streamer.request_stop()
                for f in job.get("files", []):
                    uri = f.get("gdrive_resumable_uri")
                    if uri:
                        resumable_uris.append(uri)
            self._jobs = []
            self._save_jobs_unlocked()

        for uri in resumable_uris:
            try:
                gdrive_manager.cancel_resumable_upload(uri)
            except Exception:
                pass
        for mf in meta_files:
            try:
                Path(mf).unlink(missing_ok=True)
            except Exception:
                pass
        for jid in job_ids:
            shutil.rmtree(SCRATCH_ROOT / jid, ignore_errors=True)
        self._log(
            "All Torrents Cancelled",
            "delete",
            f"Cancelled and removed all {count} torrent{'s' if count != 1 else ''} from the queue",
            drive="Torrents",
            target="Queue",
            user=user,
        )
        self._wake_event.set()
        return count

    def get_session_diagnostics(self):
        self._drain_session_alerts()
        scratch = self.get_scratch_disk_info()
        with self._lock:
            s = dict(self._settings)
            wg_on = bool(self._wg_state.get("enabled", False))
            wg_mode = self._wg_runtime_mode
            utp_eff = False if (wg_on and wg_mode == "wireproxy") else bool(s.get("enable_utp", False))
            nat = dict(self._nat_status)
            alerts = list(self._alert_log)[:20]
        return {
            "engine_available": LIBTORRENT_AVAILABLE,
            "engine_version": str(LIBTORRENT_VERSION or ""),
            "engine_source": str(LIBTORRENT_SOURCE or ""),
            "listen_port": int(s.get("listen_port") or 51413),
            "listen_interface": str(s.get("listen_interface") or "0.0.0.0"),
            "transport_mode": "TCP-only" if not utp_eff else "TCP + uTP",
            "utp_enabled": utp_eff,
            "upload_rate_limit_kbps": int(s.get("upload_rate_limit_kbps") or 0),
            "download_rate_limit_kbps": int(s.get("download_rate_limit_kbps") or 0),
            "max_connections": int(s.get("max_connections") or 300),
            "wg_enabled": wg_on,
            "wg_mode": wg_mode,
            "nat_status": nat,
            "scratch_disk": scratch,
            "recent_alerts": alerts,
        }

    def get_job_diagnostics(self, job_id: str):
        self._drain_session_alerts()
        session_diag = self.get_session_diagnostics()
        with self._lock:
            job = self._get_job_ref(job_id)
            if not job:
                raise KeyError("Torrent job not found")
            job_snap = json.loads(json.dumps(job))
            streamer = self._active_streamers.get(job_id)
            handle = streamer.handle if streamer is not None else self._active_handles.get(job_id)

        peer_info = _summarize_peer_info(handle, include_top_peers=True) if handle is not None else {
            "tcp_peers": 0,
            "utp_peers": 0,
            "tcp_down_rate": 0,
            "utp_down_rate": 0,
            "incoming_peers": 0,
            "outgoing_peers": 0,
            "unchoked_peers": 0,
            "choked_peers": 0,
            "snubbed_peers": 0,
            "top_peers": [],
        }

        handle_stats = {
            "active": handle is not None,
            "state": job_snap.get("status", ""),
            "download_rate": int(job_snap.get("stats", {}).get("download_rate") or 0),
            "peer_upload_rate": int(job_snap.get("stats", {}).get("peer_upload_rate") or 0),
            "target_upload_rate": int(job_snap.get("stats", {}).get("upload_rate") or 0),
            "peers_total": int(job_snap.get("stats", {}).get("peers") or 0),
            "seeds_total": int(job_snap.get("stats", {}).get("seeds") or 0),
            "num_complete": 0,
            "num_incomplete": 0,
            "active_pieces_in_flight": 0,
            "disk_queue_bytes": 0,
            "block_size": 16384,
            "piece_length": streamer.piece_length if streamer is not None else 0,
            "window_pieces": streamer.window_pieces if streamer is not None else 0,
        }
        trackers_summary = {"total": 0, "working": 0, "errors": 0, "sample_error": ""}

        if handle is not None:
            try:
                st = handle.status()
                handle_stats["download_rate"] = int(getattr(st, "download_payload_rate", 0) or getattr(st, "download_rate", 0) or 0)
                handle_stats["peer_upload_rate"] = int(getattr(st, "upload_payload_rate", 0) or getattr(st, "upload_rate", 0) or 0)
                handle_stats["peers_total"] = int(getattr(st, "num_peers", 0) or 0)
                handle_stats["seeds_total"] = int(getattr(st, "num_seeds", 0) or 0)
                handle_stats["num_complete"] = int(getattr(st, "num_complete", 0) or 0)
                handle_stats["num_incomplete"] = int(getattr(st, "num_incomplete", 0) or 0)
                handle_stats["disk_queue_bytes"] = int(getattr(st, "queued_bytes", 0) or 0)
            except Exception:
                pass
            try:
                dl_q = handle.get_download_queue() or []
                handle_stats["active_pieces_in_flight"] = len(dl_q)
            except Exception:
                pass
            try:
                tr_list = handle.trackers() or []
                trackers_summary["total"] = len(tr_list)
                for tr in tr_list:
                    msg = ""
                    verified = False
                    if isinstance(tr, dict):
                        msg = str(tr.get("message") or "").strip()
                        verified = bool(tr.get("verified"))
                    else:
                        msg = str(getattr(tr, "message", "") or "").strip()
                        verified = bool(getattr(tr, "verified", False))
                    if verified:
                        trackers_summary["working"] += 1
                    elif msg:
                        trackers_summary["errors"] += 1
                        if not trackers_summary["sample_error"]:
                            trackers_summary["sample_error"] = msg[:140]
            except Exception:
                pass

        # Generate plain-English actionable bottleneck hints from live telemetry
        hints = []
        peers_tot = handle_stats["peers_total"]
        connected_tot = max(int(peer_info.get("connected_peers") or 0), peers_tot)
        dl_rate = handle_stats["download_rate"]
        target_up_rate = handle_stats["target_upload_rate"]
        utp_peers = peer_info["utp_peers"]
        tcp_peers = peer_info["tcp_peers"]
        inc_peers = peer_info["incoming_peers"]
        choked_peers = peer_info["choked_peers"]
        unchoked_peers = peer_info["unchoked_peers"]
        listen_port = session_diag["listen_port"]

        buf_ready = int(job_snap.get("stats", {}).get("buffered_ahead_bytes") or 0)
        buf_cap = int(job_snap.get("stats", {}).get("window_cap_bytes") or 0)
        dest_provider = (job_snap.get("destination") or {}).get("provider", "destination")
        dest_label = {"gdrive": "Google Drive", "filejump": "FileJump", "smb": "Local SMB"}.get(dest_provider, "destination")
        buffer_saturated = (
            handle is not None
            and job_snap.get("transfer_mode", "streaming") == "streaming"
            and buf_cap > 0
            and buf_ready >= int(buf_cap * 0.85)
        )
        handle_stats["buffer_saturated"] = buffer_saturated

        if session_diag["nat_status"].get("listen_error"):
            hints.append({
                "severity": "error",
                "title": "Listen port bind error",
                "detail": session_diag["nat_status"]["listen_error"],
            })
        if buffer_saturated:
            up_str = f"{target_up_rate / 1024:.1f} KB/s" if target_up_rate < 1024 * 1024 else f"{target_up_rate / (1024 * 1024):.2f} MB/s"
            buf_mb = max(1, buf_cap // (1024 * 1024))
            buf_lbl = f"{buf_mb // 1024} GiB" if (buf_mb >= 1024 and buf_mb % 1024 == 0) else f"{buf_mb} MiB"
            hints.append({
                "severity": "info",
                "title": f"Streaming buffer full — waiting on {dest_label} upload ({up_str})",
                "detail": f"The torrent engine already filled the {buf_lbl} sliding buffer and paused pulling new pieces until {dest_label} absorbs more data. Use Temp-Disk Staging mode if you want the torrent to finish downloading at full swarm speed first.",
            })
        if handle is not None and not buffer_saturated and connected_tot >= 10 and utp_peers > tcp_peers and dl_rate < 600 * 1024:
            hints.append({
                "severity": "warn",
                "title": f"Most peers are on uTP ({utp_peers}/{connected_tot})",
                "detail": "uTP congestion control often throttles inside Docker NAT. Disable uTP in Settings → Torrents to force TCP-only.",
            })
        if handle is not None and not buffer_saturated and connected_tot >= 8 and inc_peers == 0 and dl_rate < 800 * 1024 and not session_diag["wg_enabled"]:
            hints.append({
                "severity": "warn",
                "title": "No incoming peer connections (firewalled)",
                "detail": f"Forward TCP/UDP port {listen_port} on your router or run the container with network_mode: host so UPnP/NAT-PMP can reach your router.",
            })
        if handle is not None and not buffer_saturated and connected_tot >= 10 and unchoked_peers <= 2 and choked_peers >= connected_tot - 2 and dl_rate < 400 * 1024:
            hints.append({
                "severity": "info",
                "title": f"Swarm peers are mostly choking ({choked_peers}/{connected_tot})",
                "detail": "Connected seeders have full upload slots or slow uplinks. Temp-Disk Staging mode exposes 100% of pieces to attract more active seeders.",
            })
        if handle is not None and not buffer_saturated and job_snap.get("transfer_mode") == "streaming" and dl_rate < 500 * 1024 and connected_tot >= 15 and handle_stats["active_pieces_in_flight"] <= 3:
            hints.append({
                "severity": "info",
                "title": "Few pieces in-flight inside bounded window",
                "detail": "Try increasing the sliding buffer in Settings → Torrents or using Temp-Disk Staging mode for full rarest-first parallelism.",
            })
        if session_diag["upload_rate_limit_kbps"] > 0 and session_diag["upload_rate_limit_kbps"] < 256:
            hints.append({
                "severity": "warn",
                "title": f"Low upload cap ({session_diag['upload_rate_limit_kbps']} KB/s)",
                "detail": "Very low upload caps can slow down BitTorrent reciprocity. Set Upload Rate Limit to 0 (Unlimited) in Settings → Torrents.",
            })
        if not hints and handle is not None and dl_rate >= 1024 * 1024:
            hints.append({
                "severity": "ok",
                "title": "Healthy desktop-class throughput",
                "detail": f"Pulling across {unchoked_peers} active unchoked peer{'s' if unchoked_peers != 1 else ''} over {session_diag['transport_mode']}.",
            })

        return {
            "job_id": job_id,
            "transfer_mode": job_snap.get("transfer_mode", "streaming"),
            "phase": job_snap.get("phase") or job_snap.get("status"),
            "status": job_snap.get("status"),
            "handle": handle_stats,
            "peers": peer_info,
            "trackers": trackers_summary,
            "session": session_diag,
            "hints": hints,
        }

    def reannounce_job(self, job_id: str, user="admin"):
        with self._lock:
            job = self._get_job_ref(job_id)
            if not job:
                raise KeyError("Torrent job not found")
            streamer = self._active_streamers.get(job_id)
            handle = streamer.handle if streamer is not None else self._active_handles.get(job_id)
            job_name = job.get("name") or job_id
        if handle is None:
            return {"ok": False, "message": "Torrent is not actively downloading right now."}
        try:
            try:
                handle.force_reannounce(0, -1, 1)
            except Exception:
                handle.force_reannounce()
            try:
                handle.force_dht_announce()
            except Exception:
                pass
            self._log("Torrent Re-announced", "change", f"Forced tracker & DHT re-announce for '{job_name}'", drive="Torrents", target=job_name, user=user)
            return {"ok": True, "message": "Re-announced to trackers and DHT."}
        except Exception as exc:
            return {"ok": False, "message": str(exc)}

    def _worker_loop(self):
        while True:
            self._wake_event.wait(timeout=1.5)
            self._wake_event.clear()
            self._drain_session_alerts()
            # Keep active userspace WireGuard tunnel healthy if it ever exits unexpectedly
            with self._lock:
                if (
                    self._wg_state.get("enabled")
                    and self._wg_runtime_mode == "wireproxy"
                    and (self._wg_proc is None or self._wg_proc.poll() is not None)
                ):
                    active_id = str(self._wg_state.get("active_profile_id") or "")
                    if active_id:
                        try:
                            self._start_wireguard_tunnel_unlocked(active_id)
                            if self._session is not None:
                                self._apply_session_settings(self._session)
                        except Exception:
                            pass
            while True:
                next_job_id = None
                with self._lock:
                    max_active = max(1, int(self._settings.get("max_active_torrents") or 2))
                    if len(self._active_job_ids) >= max_active:
                        break
                    # FIFO among queued jobs not already running
                    queued = [
                        j for j in reversed(self._jobs)
                        if j.get("status") == "queued" and j.get("id") not in self._active_job_ids
                    ]
                    if queued:
                        next_job_id = queued[0]["id"]
                        self._active_job_ids.add(next_job_id)
                if not next_job_id:
                    break
                t = threading.Thread(
                    target=self._run_job_wrapper,
                    args=(next_job_id,),
                    name=f"sagedrive-torrent-job-{next_job_id}",
                    daemon=True,
                )
                t.start()

    def _run_job_wrapper(self, job_id: str):
        try:
            self._run_job(job_id)
        finally:
            with self._lock:
                self._active_job_ids.discard(job_id)
                self._active_handles.pop(job_id, None)
                streamer = self._active_streamers.pop(job_id, None)
                if streamer is not None:
                    streamer.request_stop()
            self._wake_event.set()

    def _run_job(self, job_id: str):
        job_snap = self.get_job(job_id)
        if not job_snap or job_snap["status"] != "queued":
            return

        transfer_mode = "temp_disk" if job_snap.get("transfer_mode") == "temp_disk" else "streaming"
        save_dir = SCRATCH_ROOT / job_id
        handle = None
        ses = None
        streamer = None
        try:
            with self._lock:
                ses = self._ensure_session()
            save_dir.mkdir(parents=True, exist_ok=True)

            initial_active_status = "downloading_temp" if transfer_mode == "temp_disk" else "streaming"
            with self._lock:
                job = self._get_job_ref(job_id)
                if not job or job["status"] != "queued":
                    return
                job["status"] = "fetching_metadata" if not job["metadata_ready"] else initial_active_status
                job["phase"] = job["status"]
                job["error_message"] = ""
                job["updated_at"] = _now_iso()
                self._save_jobs_unlocked()

            if job_snap["source_type"] == "torrent_file" and job_snap.get("meta_file") and Path(job_snap["meta_file"]).exists():
                tinfo = lt.torrent_info(job_snap["meta_file"])
                atp = lt.add_torrent_params()
                atp.ti = tinfo
                atp.save_path = str(save_dir)
                atp.storage_mode = lt.storage_mode_t.storage_mode_sparse
            else:
                atp = lt.parse_magnet_uri(job_snap["magnet_uri"])
                atp.save_path = str(save_dir)
                atp.storage_mode = lt.storage_mode_t.storage_mode_sparse

            try:
                tflags = getattr(lt, "torrent_flags", None)
                if tflags is not None:
                    # CRITICAL: libtorrent defaults add_torrent_params.flags to (paused | auto_managed | ...).
                    # Clearing auto_managed without ALSO clearing paused leaves the torrent permanently paused!
                    auto_flag = getattr(tflags, "auto_managed", None)
                    if auto_flag is not None:
                        atp.flags &= ~auto_flag
                    paused_flag = getattr(tflags, "paused", None)
                    if paused_flag is not None:
                        atp.flags &= ~paused_flag
                    if not self._settings.get("enable_pex", True):
                        disable_pex = getattr(tflags, "disable_pex", None)
                        if disable_pex is not None:
                            atp.flags |= disable_pex
            except Exception:
                pass

            handle = ses.add_torrent(atp)
            with self._lock:
                self._active_handles[job_id] = handle
            try:
                tflags = getattr(lt, "torrent_flags", None)
                if tflags is not None and hasattr(handle, "unset_flags"):
                    auto_flag = getattr(tflags, "auto_managed", None)
                    paused_flag = getattr(tflags, "paused", None)
                    if auto_flag is not None:
                        handle.unset_flags(auto_flag)
                    if paused_flag is not None:
                        handle.unset_flags(paused_flag)
            except Exception:
                pass
            try:
                handle.resume()
            except Exception:
                pass
            try:
                max_conn_per = min(200, max(80, int(self._settings.get("max_connections") or 300)))
                max_up_per = max(8, int(self._settings.get("max_uploads") or 12))
                handle.set_max_connections(max_conn_per)
                handle.set_max_uploads(max_up_per)
            except Exception:
                pass

            extra_trackers = list(self._parse_extra_trackers(self._settings.get("extra_trackers", "")))
            for tr_url in WG_TCP_FALLBACK_TRACKERS:
                if tr_url not in extra_trackers:
                    extra_trackers.append(tr_url)
            for tr_url in extra_trackers:
                try:
                    handle.add_tracker({"url": tr_url, "tier": 1})
                except Exception:
                    pass
            try:
                handle.force_reannounce()
                handle.force_dht_announce()
            except Exception:
                pass

            # Wait for magnet metadata if needed
            meta_start = time.time()
            meta_deadline = meta_start + 180.0
            last_nudge = meta_start
            while not handle.status().has_metadata:
                cur = self._get_job_ref(job_id)
                if not cur or cur["status"] in ("paused", "cancelled"):
                    raise InterruptedError("Paused while fetching metadata")
                st = handle.status()
                peers_now = int(getattr(st, "num_peers", 0) or 0)
                seeds_now = int(getattr(st, "num_seeds", 0) or 0)
                self._update_live_stats(
                    job_id,
                    peers=peers_now,
                    seeds=seeds_now,
                )
                now_ts = time.time()
                if peers_now == 0 and (now_ts - last_nudge) >= 6.0:
                    last_nudge = now_ts
                    try:
                        handle.force_reannounce(0, -1, 1)
                    except Exception:
                        try:
                            handle.force_reannounce()
                        except Exception:
                            pass
                    try:
                        handle.force_dht_announce()
                    except Exception:
                        pass
                if now_ts > meta_deadline:
                    raise TimeoutError("Timed out waiting for magnet metadata (no peers responded within 3 minutes)")
                time.sleep(0.35)

            tinfo = handle.torrent_file()

            # Populate files list from resolved magnet metadata if not yet populated
            fstorage = tinfo.files()
            first_selected_idx = None
            with self._lock:
                job = self._get_job_ref(job_id)
                if not job:
                    raise InterruptedError("Job deleted")
                if not job["files"]:
                    resolved_files = []
                    for i in range(fstorage.num_files()):
                        fp = fstorage.file_path(i)
                        if "_____padding_file_" in fp:
                            continue
                        rel_path = _sanitize_rel_path(fp)
                        resolved_files.append({
                            "index": i,
                            "name": posixpath.basename(rel_path),
                            "relative_path": rel_path,
                            "size": int(fstorage.file_size(i)),
                            "offset": int(fstorage.file_offset(i)),
                            "selected": True,
                            "downloaded_bytes": 0,
                            "uploaded_bytes": 0,
                            "status": "queued",
                            "error": "",
                            "cloud_file_id": "",
                        })
                    job["files"] = resolved_files
                    job["name"] = tinfo.name() or job["name"]
                    job["metadata_ready"] = True
                for f in job["files"]:
                    f.setdefault("downloaded_bytes", 0)
                    if f.get("selected", True) and f.get("status") not in ("completed", "skipped"):
                        if first_selected_idx is None:
                            first_selected_idx = int(f["index"])
                job["status"] = initial_active_status
                job["phase"] = initial_active_status
                self._recompute_job_totals(job)
                self._save_jobs_unlocked()

            win_bytes = int(self._settings["window_mb"]) * 1024 * 1024
            streamer = _ActiveJobStreamer(
                self, job_id, handle, tinfo, save_dir, win_bytes, transfer_mode=transfer_mode
            )
            with self._lock:
                self._active_streamers[job_id] = streamer

            # Immediately prioritize the first selected file so seeders stay connected and pipeline fast
            if first_selected_idx is not None:
                fp_start, fp_end = streamer.file_piece_bounds(first_selected_idx)
                if transfer_mode == "temp_disk":
                    streamer.set_full_file_window(fp_start, fp_end, force=True)
                else:
                    streamer.set_window(fp_start, fp_end, force=True)

            # Process selected files strictly 1 file at a time within this torrent job
            while True:
                next_file = None
                with self._lock:
                    job = self._get_job_ref(job_id)
                    if not job or job["status"] in ("paused", "cancelled"):
                        raise InterruptedError("Paused or cancelled")
                    for f in job["files"]:
                        if f.get("selected", True) and f.get("status") not in ("completed", "skipped"):
                            next_file = dict(f)
                            f["status"] = initial_active_status
                            f["error"] = ""
                            job["status"] = initial_active_status
                            job["phase"] = initial_active_status
                            job["active_file"] = f.get("name") or ""
                            break
                    self._save_jobs_unlocked()
                if not next_file:
                    break

                if transfer_mode == "temp_disk":
                    self._stage_and_upload_single_file(job_id, streamer, handle, tinfo, save_dir, next_file)
                else:
                    self._stream_single_file(job_id, streamer, handle, tinfo, save_dir, next_file)

            # All selected files finished!
            with self._lock:
                job = self._get_job_ref(job_id)
                if job and job["status"] not in ("paused", "cancelled"):
                    job["status"] = "completed"
                    job["phase"] = "completed"
                    job["active_file"] = ""
                    job["completed_at"] = _now_iso()
                    job["updated_at"] = job["completed_at"]
                    job["stats"]["download_rate"] = 0
                    job["stats"]["upload_rate"] = 0
                    job["stats"]["peer_upload_rate"] = 0
                    job["stats"]["window_bytes"] = 0
                    job["stats"]["buffered_ahead_bytes"] = 0
                    job["stats"]["in_flight_bytes"] = 0
                    job["stats"]["eta_seconds"] = 0
                    self._recompute_job_totals(job)
                    self._save_jobs_unlocked()
                    dest = job["destination"]
                    verb = "Staged & uploaded" if transfer_mode == "temp_disk" else "Streamed"
                    self._log(
                        "Torrent Completed",
                        "add",
                        f"{verb} '{job['name']}' to {dest['account_name']} ({dest['folder_path']})",
                        drive=dest["account_name"],
                        target=job["name"],
                        user=job.get("created_by", "admin"),
                    )

        except InterruptedError:
            with self._lock:
                job = self._get_job_ref(job_id)
                if job and job["status"] != "cancelled":
                    job["status"] = "paused"
                    job["phase"] = "paused"
                    for f in job.get("files", []):
                        if f.get("status") in ("streaming", "downloading_temp", "uploading_temp"):
                            f["status"] = "paused"
                    job["stats"]["download_rate"] = 0
                    job["stats"]["upload_rate"] = 0
                    job["stats"]["window_bytes"] = 0
                    job["stats"]["buffered_ahead_bytes"] = 0
                    job["stats"]["in_flight_bytes"] = 0
                    job["updated_at"] = _now_iso()
                    self._save_jobs_unlocked()
        except Exception as exc:
            err_msg = str(exc)
            with self._lock:
                job = self._get_job_ref(job_id)
                if job and job["status"] != "cancelled":
                    job["status"] = "error"
                    job["phase"] = "error"
                    job["error_message"] = err_msg
                    for f in job.get("files", []):
                        if f.get("status") in ("streaming", "downloading_temp", "uploading_temp"):
                            f["status"] = "error"
                            f["error"] = err_msg
                    job["stats"]["download_rate"] = 0
                    job["stats"]["upload_rate"] = 0
                    job["stats"]["window_bytes"] = 0
                    job["stats"]["buffered_ahead_bytes"] = 0
                    job["stats"]["in_flight_bytes"] = 0
                    job["updated_at"] = _now_iso()
                    self._save_jobs_unlocked()
                    self._log(
                        "Torrent Error",
                        "change",
                        f"Torrent '{job['name']}' failed: {err_msg}",
                        drive=job["destination"]["account_name"],
                        target=job["name"],
                        user=job.get("created_by", "admin"),
                    )
        finally:
            if streamer is not None:
                streamer.request_stop()
            preserve_temp = False
            with self._lock:
                self._active_handles.pop(job_id, None)
                self._active_streamers.pop(job_id, None)
                j_end = self._get_job_ref(job_id)
                if (
                    transfer_mode == "temp_disk"
                    and j_end is not None
                    and j_end.get("status") in ("paused", "error")
                ):
                    preserve_temp = True
            if ses is not None and handle is not None:
                try:
                    if preserve_temp:
                        ses.remove_torrent(handle)
                    else:
                        ses.remove_torrent(handle, lt.session.delete_files)
                except Exception:
                    try:
                        ses.remove_torrent(handle)
                    except Exception:
                        pass
            if not preserve_temp:
                shutil.rmtree(save_dir, ignore_errors=True)

    def _stage_and_upload_single_file(self, job_id: str, streamer: _ActiveJobStreamer, handle, tinfo, save_dir: Path, file_rec: dict):
        """
        Two-phase Temp-Disk Staging pipeline:
        Phase 1 (downloading_temp): Unrestricted rarest-first download across 100% of this file's
          pieces for maximum PC-class swarm throughput.
        Phase 2 (uploading_temp): Full sequential upload from local temp file to Google Drive,
          FileJump, or Local SMB NAS, followed by immediate deletion of the temp file.
        """
        job = self.get_job(job_id)
        dest = job["destination"]
        provider = dest["provider"]
        account_id = dest["account_id"]
        folder_id = dest["folder_id"]
        conflict_action = dest["conflict_action"]

        fidx = int(file_rec["index"])
        fstorage = tinfo.files()
        file_size = int(fstorage.file_size(fidx))
        file_offset = int(fstorage.file_offset(fidx))
        rel_path = file_rec["relative_path"]
        filename = file_rec["name"]
        mime_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        raw_fp = str(fstorage.file_path(fidx)).replace("\\", "/").lstrip("/")
        backing_path = save_dir / raw_fp

        # Honor skip conflict policy before downloading
        if conflict_action == "skip":
            if provider == "gdrive":
                target_parent, actual_name = gdrive_manager.resolve_upload_target(
                    folder_id, filename, relative_path=rel_path, account_id=account_id
                )
                existing = gdrive_manager.find_items_by_name(target_parent, actual_name, account_id=account_id)
                if existing:
                    self._mark_file_completed(job_id, fidx, file_size, existing[0].get("id", ""))
                    return
            elif provider == "smb":
                base_norm = smb_manager.sanitize_smb_path(dest.get("folder_path") or folder_id or "/", allow_root=True)
                rel_clean = _sanitize_rel_path(rel_path)
                raw_dest = (f"/{rel_clean}" if base_norm == "/" else f"{base_norm.rstrip('/')}/{rel_clean}")
                resolved_path, should_skip = smb_manager.prepare_upload_target(
                    account_id, raw_dest, conflict_action=conflict_action
                )
                if should_skip:
                    self._mark_file_completed(job_id, fidx, file_size, resolved_path)
                    return

        # Phase 1: Full rarest-first download to temporary scratch storage
        if file_size > 0:
            fp_start, fp_end = streamer.file_piece_bounds(fidx)
            streamer.set_full_file_window(fp_start, fp_end, force=True)
            total_file_pieces = max(1, fp_end - fp_start + 1)

            while True:
                streamer._check_abort()
                have_count = 0
                for p in range(fp_start, fp_end + 1):
                    if handle.have_piece(p):
                        have_count += 1
                if have_count >= total_file_pieces:
                    self._update_file_download_progress(job_id, fidx, file_size)
                    streamer.refresh_stats(fp_start, fp_end, force=True)
                    break

                approx_bytes = min(file_size, have_count * streamer.piece_length)
                # Add live in-flight bytes for smooth progress movement on large piece sizes
                try:
                    for item in (handle.get_download_queue() or []):
                        if not isinstance(item, dict):
                            continue
                        pidx = int(item.get("piece_index", -1))
                        if fp_start <= pidx <= fp_end and not handle.have_piece(pidx):
                            fin_b = int(item.get("finished") or 0) + int(item.get("writing") or 0)
                            approx_bytes = min(file_size, approx_bytes + fin_b * 16384)
                except Exception:
                    pass

                self._update_file_download_progress(job_id, fidx, approx_bytes)
                streamer.refresh_stats(fp_start, fp_end, force=False)
                time.sleep(0.25)

            # Flush libtorrent's disk cache so the staged file is 100% readable on disk
            try:
                handle.flush_cache()
            except Exception:
                pass
            flush_deadline = time.time() + 30.0
            while time.time() < flush_deadline:
                streamer._check_abort()
                if backing_path.exists():
                    try:
                        if backing_path.stat().st_size >= file_size:
                            break
                    except Exception:
                        pass
                time.sleep(0.1)
            if not backing_path.exists():
                raise FileNotFoundError(f"Staged temp file not found on scratch disk: {backing_path.name}")

        # Phase 2: Upload sequentially at full line speed to cloud / SMB destination
        with self._lock:
            j = self._get_job_ref(job_id)
            if j:
                j["status"] = "uploading_temp"
                j["phase"] = "uploading_temp"
                for f in j.get("files", []):
                    if f["index"] == fidx:
                        f["status"] = "uploading_temp"
                        f["downloaded_bytes"] = file_size
                        break
                j["stats"]["download_rate"] = 0
                self._recompute_job_totals(j)
                self._save_jobs_unlocked()

        # Pause peer downloads for this file while pushing to cloud so upload gets full NIC headroom
        streamer.clear_all_priorities()

        cloud_file_id = ""
        if file_size == 0:
            if provider == "gdrive":
                gdrive_manager.upload_file(
                    folder_id, filename, b"", mime_type=mime_type,
                    relative_path=rel_path, account_id=account_id,
                    total_size=0, conflict_action=conflict_action,
                )
            elif provider == "filejump":
                cloud_file_id = filejump_manager.upload_file(
                    folder_id, filename, b"", mime_type=mime_type,
                    relative_path=rel_path, account_id=account_id,
                    total_size=0, conflict_action=conflict_action,
                )
            elif provider == "smb":
                base_norm = smb_manager.sanitize_smb_path(dest.get("folder_path") or folder_id or "/", allow_root=True)
                rel_clean = _sanitize_rel_path(rel_path)
                raw_dest = (f"/{rel_clean}" if base_norm == "/" else f"{base_norm.rstrip('/')}/{rel_clean}")
                resolved_path, _ = smb_manager.prepare_upload_target(account_id, raw_dest, conflict_action=conflict_action)
                w = smb_manager.PersistentSMBWriter(account_id, resolved_path)
                try:
                    w.write_chunk(b"", offset=0, truncate=True)
                finally:
                    w.close()
                cloud_file_id = resolved_path
        elif provider == "gdrive":
            resumable_uri = file_rec.get("gdrive_resumable_uri") or ""
            offset = 0
            if resumable_uri:
                try:
                    offset = int(gdrive_manager.query_resumable_offset(resumable_uri, total_size=file_size))
                except Exception:
                    resumable_uri = ""
                    offset = 0
            if not resumable_uri:
                resumable_uri = gdrive_manager.start_resumable_upload(
                    folder_id, filename, mime_type=mime_type, total_size=file_size,
                    relative_path=rel_path, account_id=account_id, conflict_action=conflict_action,
                )
                with self._lock:
                    j = self._get_job_ref(job_id)
                    if j:
                        for f in j["files"]:
                            if f["index"] == fidx:
                                f["gdrive_resumable_uri"] = resumable_uri
                                break
                        self._save_jobs_unlocked()
            chunk_unit = 16 * 1024 * 1024
            fd = os.open(str(backing_path), os.O_RDONLY)
            try:
                while offset < file_size:
                    streamer._check_abort()
                    want = min(chunk_unit, file_size - offset)
                    data = os.pread(fd, want, offset)
                    if not data:
                        raise RuntimeError(f"Unexpected EOF reading staged temp file at offset {offset}")
                    offset = gdrive_manager.push_resumable_chunk(
                        resumable_uri, data, offset, total_size=file_size
                    )
                    streamer.on_temp_bytes_uploaded(fidx, offset, len(data), force_stats=True)
            finally:
                try:
                    os.close(fd)
                except Exception:
                    pass
        elif provider == "filejump":
            reader = _LocalFileUploadReader(streamer, fidx, file_size, backing_path)
            try:
                cloud_file_id = filejump_manager.upload_file(
                    folder_id, filename, reader, mime_type=mime_type,
                    relative_path=rel_path, account_id=account_id,
                    total_size=file_size, conflict_action=conflict_action,
                )
            finally:
                reader.close()
        elif provider == "smb":
            base_norm = smb_manager.sanitize_smb_path(dest.get("folder_path") or folder_id or "/", allow_root=True)
            rel_clean = _sanitize_rel_path(rel_path)
            raw_dest = (f"/{rel_clean}" if base_norm == "/" else f"{base_norm.rstrip('/')}/{rel_clean}")
            resolved_path, should_skip = smb_manager.prepare_upload_target(
                account_id, raw_dest, conflict_action=conflict_action
            )
            if not should_skip:
                smb_writer = smb_manager.PersistentSMBWriter(account_id, resolved_path)
                chunk_unit = 4 * 1024 * 1024
                offset = 0
                fd = os.open(str(backing_path), os.O_RDONLY)
                try:
                    while offset < file_size:
                        streamer._check_abort()
                        want = min(chunk_unit, file_size - offset)
                        data = os.pread(fd, want, offset)
                        if not data:
                            break
                        smb_writer.write_chunk(data, offset=offset, truncate=(offset == 0))
                        offset += len(data)
                        streamer.on_temp_bytes_uploaded(fidx, offset, len(data), force_stats=False)
                finally:
                    smb_writer.close()
                    try:
                        os.close(fd)
                    except Exception:
                        pass
            cloud_file_id = resolved_path
        else:
            raise ValueError(f"Unsupported provider: {provider}")

        # Immediately delete temp staged file once destination confirms upload!
        try:
            backing_path.unlink(missing_ok=True)
        except Exception:
            pass
        self._mark_file_completed(job_id, fidx, file_size, cloud_file_id)

    def _mark_file_completed(self, job_id: str, fidx: int, file_size: int, cloud_file_id: str = ""):
        with self._lock:
            j = self._get_job_ref(job_id)
            if j:
                for f in j["files"]:
                    if f["index"] == fidx:
                        f["status"] = "completed"
                        f["downloaded_bytes"] = file_size
                        f["uploaded_bytes"] = file_size
                        f["cloud_file_id"] = str(cloud_file_id or "")
                        f["error"] = ""
                        f.pop("gdrive_resumable_uri", None)
                        break
                self._recompute_job_totals(j)
                self._save_jobs_unlocked()

    def _stream_single_file(self, job_id: str, streamer: _ActiveJobStreamer, handle, tinfo, save_dir: Path, file_rec: dict):
        job = self.get_job(job_id)
        dest = job["destination"]
        provider = dest["provider"]
        account_id = dest["account_id"]
        folder_id = dest["folder_id"]
        conflict_action = dest["conflict_action"]

        fidx = int(file_rec["index"])
        fstorage = tinfo.files()
        file_size = int(fstorage.file_size(fidx))
        file_offset = int(fstorage.file_offset(fidx))
        rel_path = file_rec["relative_path"]
        filename = file_rec["name"]
        mime_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        raw_fp = str(fstorage.file_path(fidx)).replace("\\", "/").lstrip("/")
        backing_path = save_dir / raw_fp

        # Immediately keep this file's sliding window prioritized before any destination API calls
        fp_start, fp_end = streamer.file_piece_bounds(fidx)
        streamer.set_window(fp_start, fp_end, force=True)

        cloud_file_id = ""
        if provider == "gdrive":
            cloud_file_id = self._stream_file_to_gdrive(
                job_id, streamer, fidx, file_size, file_offset, backing_path,
                folder_id, filename, rel_path, mime_type, account_id, conflict_action, file_rec,
            )
        elif provider == "filejump":
            cloud_file_id = self._stream_file_to_filejump(
                job_id, streamer, fidx, file_size, file_offset, backing_path,
                folder_id, filename, rel_path, mime_type, account_id, conflict_action,
            )
        elif provider == "smb":
            folder_path = dest.get("folder_path") or folder_id or "/"
            cloud_file_id = self._stream_file_to_smb(
                job_id, streamer, fidx, file_size, file_offset, backing_path,
                folder_path, rel_path, account_id, conflict_action,
            )
        else:
            raise ValueError(f"Unsupported provider: {provider}")

        # Immediately unlink sparse backing file so container scratch stays near zero
        try:
            backing_path.unlink(missing_ok=True)
        except Exception:
            pass

        with self._lock:
            j = self._get_job_ref(job_id)
            if j:
                for f in j["files"]:
                    if f["index"] == fidx:
                        f["status"] = "completed"
                        f["uploaded_bytes"] = file_size
                        f["cloud_file_id"] = str(cloud_file_id or "")
                        f["error"] = ""
                        f.pop("gdrive_resumable_uri", None)
                        break
                self._recompute_job_totals(j)
                self._save_jobs_unlocked()

    def _stream_file_to_gdrive(
        self, job_id, streamer, fidx, file_size, file_offset, backing_path,
        folder_id, filename, rel_path, mime_type, account_id, conflict_action, file_rec,
    ):
        # Honor skip conflict policy before starting any download pieces
        if conflict_action == "skip":
            target_parent, actual_name = gdrive_manager.resolve_upload_target(
                folder_id, filename, relative_path=rel_path, account_id=account_id
            )
            existing = gdrive_manager.find_items_by_name(target_parent, actual_name, account_id=account_id)
            if existing:
                return existing[0].get("id", "")

        resumable_uri = file_rec.get("gdrive_resumable_uri") or ""
        offset = 0
        if resumable_uri:
            try:
                offset = int(gdrive_manager.query_resumable_offset(resumable_uri, total_size=file_size))
            except Exception:
                resumable_uri = ""
                offset = 0

        if not resumable_uri:
            resumable_uri = gdrive_manager.start_resumable_upload(
                folder_id,
                filename,
                mime_type=mime_type,
                total_size=file_size,
                relative_path=rel_path,
                account_id=account_id,
                conflict_action=conflict_action,
            )
            with self._lock:
                j = self._get_job_ref(job_id)
                if j:
                    for f in j["files"]:
                        if f["index"] == fidx:
                            f["gdrive_resumable_uri"] = resumable_uri
                            break
                    self._save_jobs_unlocked()

        if file_size == 0:
            gdrive_manager.upload_file(
                folder_id, filename, b"", mime_type=mime_type,
                relative_path=rel_path, account_id=account_id,
                total_size=0, conflict_action=conflict_action,
            )
            return ""

        min_chunk_unit = 8 * 1024 * 1024   # 8 MiB minimum (multiple of 256 KiB required by Google Drive)
        max_chunk_unit = 16 * 1024 * 1024  # 16 MiB burst when contiguous verified bytes are already buffered
        fd = None
        punched_up_to = offset
        try:
            while offset < file_size:
                streamer._check_abort()
                rem_bytes = file_size - offset
                ready_now = streamer.peek_contiguous_ready_bytes(
                    file_offset + offset, min(max_chunk_unit, rem_bytes), fidx
                )
                if ready_now >= max_chunk_unit and rem_bytes >= max_chunk_unit:
                    target_chunk = max_chunk_unit
                else:
                    target_chunk = min(min_chunk_unit, rem_bytes)
                buf = bytearray()
                cur_read_pos = offset
                while len(buf) < target_chunk:
                    want = target_chunk - len(buf)
                    ready_len = streamer.wait_for_range(file_offset + cur_read_pos, want, fidx, cur_read_pos)
                    data, fd = streamer.read_flushed_bytes(backing_path, cur_read_pos, ready_len, fd=fd)
                    buf.extend(data)
                    cur_read_pos += len(data)

                offset = gdrive_manager.push_resumable_chunk(
                    resumable_uri, bytes(buf), offset, total_size=file_size
                )
                streamer.on_bytes_streamed(fidx, offset, len(buf), force_stats=True)

                # Safely punch holes strictly on completed prior pieces
                if fd is not None:
                    safe_end = ((max(0, offset - streamer.piece_length)) // 4096) * 4096
                    if safe_end > punched_up_to:
                        _punch_hole_fd(fd, punched_up_to, safe_end - punched_up_to)
                        punched_up_to = safe_end
        finally:
            if fd is not None:
                try:
                    if file_size > punched_up_to:
                        _punch_hole_fd(fd, punched_up_to, file_size - punched_up_to)
                    os.close(fd)
                except Exception:
                    pass
        return ""

    def _stream_file_to_filejump(
        self, job_id, streamer, fidx, file_size, file_offset, backing_path,
        folder_id, filename, rel_path, mime_type, account_id, conflict_action,
    ):
        if file_size == 0:
            return filejump_manager.upload_file(
                folder_id, filename, b"", mime_type=mime_type,
                relative_path=rel_path, account_id=account_id,
                total_size=0, conflict_action=conflict_action,
            )

        # Hot-start pre-buffer up to 4 MiB (1-2 pieces) so FileJump upload starts flowing immediately
        prebuf = min(file_size, 4 * 1024 * 1024)
        streamer.wait_initial_buffer(fidx, target_bytes=prebuf)
        reader = _TorrentSequentialReader(streamer, fidx, file_size, file_offset, backing_path)
        try:
            return filejump_manager.upload_file(
                folder_id,
                filename,
                reader,
                mime_type=mime_type,
                relative_path=rel_path,
                account_id=account_id,
                total_size=file_size,
                conflict_action=conflict_action,
            )
        finally:
            reader.close()

    def _stream_file_to_smb(
        self, job_id, streamer, fidx, file_size, file_offset, backing_path,
        base_folder_path, rel_path, share_id, conflict_action,
    ):
        base_norm = smb_manager.sanitize_smb_path(base_folder_path or "/", allow_root=True)
        rel_clean = _sanitize_rel_path(rel_path)
        raw_dest = (f"/{rel_clean}" if base_norm == "/" else f"{base_norm.rstrip('/')}/{rel_clean}")
        resolved_path, should_skip = smb_manager.prepare_upload_target(
            share_id, raw_dest, conflict_action=conflict_action
        )
        if should_skip:
            return resolved_path

        smb_writer = smb_manager.PersistentSMBWriter(share_id, resolved_path)
        if file_size == 0:
            try:
                smb_writer.write_chunk(b"", offset=0, truncate=True)
            finally:
                smb_writer.close()
            return resolved_path

        min_chunk_unit = 1 * 1024 * 1024  # 1 MiB minimum for responsive progress on live downloads
        max_chunk_unit = 4 * 1024 * 1024  # 4 MiB burst when pieces are already buffered in sliding window
        offset = 0
        fd = None
        punched_up_to = 0
        try:
            while offset < file_size:
                streamer._check_abort()
                rem_bytes = file_size - offset
                ready_now = streamer.peek_contiguous_ready_bytes(
                    file_offset + offset, min(max_chunk_unit, rem_bytes), fidx
                )
                target_chunk = min(rem_bytes, max(min_chunk_unit, ready_now))
                buf = bytearray()
                cur_read_pos = offset
                while len(buf) < target_chunk:
                    want = target_chunk - len(buf)
                    ready_len = streamer.wait_for_range(file_offset + cur_read_pos, want, fidx, cur_read_pos)
                    data, fd = streamer.read_flushed_bytes(backing_path, cur_read_pos, ready_len, fd=fd)
                    buf.extend(data)
                    cur_read_pos += len(data)

                smb_writer.write_chunk(
                    bytes(buf), offset=offset, truncate=(offset == 0)
                )
                offset += len(buf)
                streamer.on_bytes_streamed(fidx, offset, len(buf))

                if fd is not None:
                    safe_end = ((max(0, offset - streamer.piece_length)) // 4096) * 4096
                    if safe_end > punched_up_to:
                        _punch_hole_fd(fd, punched_up_to, safe_end - punched_up_to)
                        punched_up_to = safe_end
        finally:
            smb_writer.close()
            if fd is not None:
                try:
                    if file_size > punched_up_to:
                        _punch_hole_fd(fd, punched_up_to, file_size - punched_up_to)
                    os.close(fd)
                except Exception:
                    pass
        return resolved_path


_manager_instance = None
_manager_lock = threading.Lock()


def get_manager(activity_logger=None) -> TorrentManager:
    global _manager_instance
    with _manager_lock:
        if _manager_instance is None:
            _manager_instance = TorrentManager(activity_logger=activity_logger)
        elif activity_logger is not None:
            _manager_instance.set_activity_logger(activity_logger)
        return _manager_instance
