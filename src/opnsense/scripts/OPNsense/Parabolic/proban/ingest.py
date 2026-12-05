# Firewall filter-log (IPv4 + IPv6) and Suricata eve.json ingestion.
import datetime
import json
import os
import time

from . import rules, store
from .config import wan_label

MAX_LINES = 1000
MAX_BYTES = 1024 * 1024
MAX_LINE_BYTES = 64 * 1024
MAX_SECONDS = 0.25


def resolve_log(path):
    """Return the log file to actually open for `path`.

    OPNsense writes its filter log to a dated file (``filter_YYYYMMDD.log``) and
    only creates the ``latest.log`` symlink from the ``syslog archive`` cron job,
    which runs hourly. So for up to an hour after boot -- and briefly after a log
    rotation -- ``/var/log/filter/latest.log`` does not exist even though the filter
    log is actively being written, and a plain ``open()`` would go blind the whole
    time (FileNotFoundError, ingest 0). Instead, fall back to the newest
    ``<subject>_<date>.log`` in the same directory: exactly the file ``latest.log``
    would point at (what ``scripts/syslog/log_archive`` and the GUI's own
    ``read_log.py`` resolve to). The dated file and the symlink share an inode, so
    offset/rotation tracking stays seamless across the transition. Only a missing
    ``latest.log`` gets this treatment; any other configured path (e.g. Suricata's
    eve.json) is returned unchanged so its own absence handling still applies."""
    if os.path.exists(path) or os.path.basename(path) != "latest.log":
        return path
    directory = os.path.dirname(path)
    subject = os.path.basename(directory)
    if not subject:
        return path
    prefix = subject + "_"
    try:
        names = os.listdir(directory)
    except OSError:
        return path
    newest = None
    for name in names:
        if not (name.startswith(prefix) and name.endswith(".log")):
            continue
        stamp = name[len(prefix):-4].split(".", 1)[0]   # YYYYMMDD, before any rotate .SEQ
        if len(stamp) == 8 and stamp.isdigit() and (newest is None or name > newest):
            newest = name                               # lexical max == newest date, live file over rotated .SEQ
    return os.path.join(directory, newest) if newest else path


def read_lines(connection, path, key):
    try:
        handle = open(resolve_log(path), "rb")
    except FileNotFoundError:
        for suffix in ("_pending", "_backlog"):
            if store.gs(connection, key + suffix) not in ("", "0"):
                store.ss(connection, key + suffix, 0)
        return
    with handle:
        info = os.fstat(handle.fileno())
        identity = f"{info.st_dev}:{info.st_ino}"
        previous = store.gs(connection, key + "_identity")
        offset = int(store.gs(connection, key, "0") or 0)
        discarding = store.gs(connection, key + "_discarding") == "1"
        if (previous and previous != identity) or offset > info.st_size:
            offset = 0
            discarding = False
        handle.seek(offset)
        consumed = 0
        oversized = 0
        partial = False
        deadline = time.monotonic() + MAX_SECONDS
        for scanned in range(MAX_LINES):
            if consumed >= MAX_BYTES or time.monotonic() >= deadline:
                break
            start = handle.tell()
            line = handle.readline(min(MAX_LINE_BYTES + 1, MAX_BYTES - consumed))
            if not line:
                break
            consumed += len(line)
            if discarding:
                discarding = not line.endswith(b"\n")
                continue
            if len(line) > MAX_LINE_BYTES:
                oversized += 1
                discarding = not line.endswith(b"\n")
                continue
            if not line.endswith(b"\n"):
                handle.seek(start)
                partial = True
                break
            yield line.decode("utf-8", errors="ignore")
        store.ss(connection, key, handle.tell())
        store.ss(connection, key + "_identity", identity)
        store.ss(connection, key + "_discarding", int(discarding))
        backlog = max(0, os.fstat(handle.fileno()).st_size - handle.tell())
        store.ss(connection, key + "_backlog", backlog)
        store.ss(connection, key + "_pending", int(backlog > 0 and not partial))
        if oversized:
            store.ss(connection, key + "_oversized", int(store.gs(connection, key + "_oversized", "0")) + oversized)


def parse_ts(s, default):
    try:
        return int(datetime.datetime.fromisoformat(s.replace("+0000", "+00:00")).timestamp())
    except Exception:
        return default


ACTIVITY_BUCKET = 600        # iface_activity: 10-minute buckets...
ACTIVITY_KEEP = 3600         # ...kept for an hour
WAN_WARN_MIN = 10            # blocked packets/hour on an unwatched interface before warning


def record_activity(c, seen, now):
    """Add this batch's blocked-internet-packet counts ({device: n}) to the iface_activity
    state the WAN picker and the unwatched-interface warning read."""
    if not seen:
        return
    try:
        activity = json.loads(store.gs(c, "iface_activity", "{}") or "{}")
    except ValueError:
        activity = {}
    if not isinstance(activity, dict):
        activity = {}
    bucket = str(now - now % ACTIVITY_BUCKET)
    for device, count in seen.items():
        info = activity.get(device) if isinstance(activity.get(device), dict) else {}
        buckets = info.get("buckets") if isinstance(info.get("buckets"), dict) else {}
        buckets[bucket] = int(buckets.get(bucket, 0)) + count
        activity[device] = {"last": now, "buckets": buckets}
    cutoff = now - ACTIVITY_KEEP
    for device in list(activity):
        info = activity[device] if isinstance(activity[device], dict) else {}
        buckets = {k: v for k, v in (info.get("buckets") or {}).items()
                   if str(k).isdigit() and int(k) + ACTIVITY_BUCKET > cutoff}
        if buckets:
            info["buckets"] = buckets
        else:
            del activity[device]
    store.ss(c, "iface_activity", json.dumps(activity, sort_keys=True))


def hourly_activity(c, now):
    """{device: blocked internet packets in the last hour}."""
    try:
        activity = json.loads(store.gs(c, "iface_activity", "{}") or "{}")
    except ValueError:
        return {}
    cutoff = now - ACTIVITY_KEEP
    totals = {}
    for device, info in (activity.items() if isinstance(activity, dict) else ()):
        buckets = info.get("buckets") if isinstance(info, dict) else None
        totals[device] = sum(int(v) for k, v in (buckets or {}).items()
                             if str(k).isdigit() and int(k) + ACTIVITY_BUCKET > cutoff)
    return totals


def wan_warning(cfg, now, c):
    """Why ProBAN isn't reading blocked traffic, or "" when it is (or can't tell yet):
    no interface to watch, or blocked internet traffic arriving only on interfaces it
    doesn't watch. Shown on the dashboard so a wrong WAN choice can't fail silently (#14)."""
    if not cfg.sources.get("firewall", True):
        return ""
    where = "Settings → WAN interfaces"
    if not cfg.wan_devices:
        if cfg.wan_source == "none":
            return (f"ProBAN doesn't know which interface faces the internet yet, so it isn't reading "
                    f"any blocked traffic. Open {where} and save.")
        if cfg.wan_mode == "manual":
            return f"No WAN interface is selected, so ProBAN isn't reading any blocked traffic. Pick one under {where}."
        return (f"ProBAN found no internet-facing interface, so it isn't reading any blocked traffic. "
                f"Pick the right one under {where} (Manual).")
    hourly = hourly_activity(c, now)
    if any(hourly.get(device) for device in cfg.wan_devices):
        return ""
    elsewhere = sorted(((count, device) for device, count in hourly.items()
                        if device not in cfg.wan_devices and count >= WAN_WARN_MIN), reverse=True)
    if not elsewhere:
        return ""
    count, device = elsewhere[0]
    watching = ", ".join(sorted(wan_label(cfg, d) for d in cfg.wan_devices))
    return (f"Blocked internet traffic is arriving on {wan_label(cfg, device)} ({count} packets in the "
            f"last hour), but ProBAN is watching {watching}, which has seen none. Check {where}.")


def ingest_fwlog(cfg, c, now, pending=None):
    events = []
    seen = {}
    for line in read_lines(c, cfg.fwlog, "fw_offset"):
        if (",block,in," not in line) and (",pass,in," not in line):
            continue
        sp = line.split(" ", 3)
        ets = parse_ts(sp[1], now) if len(sp) > 1 else now
        i = line.rfind("] ")
        p2 = (line[i + 2:] if i >= 0 else line).split(",")
        if len(p2) < 9 or p2[7] != "in" or p2[6] not in ("block", "pass"):
            continue
        device = p2[4]
        ver = p2[8]
        if ver == "4":
            if len(p2) < 23:
                continue
            protocol, src, dst, dport = p2[16], p2[18], p2[19], p2[21]
            flag_index = 23
        elif ver == "6":
            if len(p2) < 20:
                continue
            protocol, src, dst, dport = p2[12], p2[15], p2[16], p2[18]
            flag_index = 20
        else:
            continue
        if not src or rules.allowed(cfg, src):
            continue
        if p2[6] == "block":
            seen[device] = seen.get(device, 0) + 1
        if device not in cfg.wan_devices:
            continue

        dport_int = int(dport) if str(dport).strip().isdigit() else -1
        if not 1 <= dport_int <= 65535 or dport_int in cfg.protected_port_set:
            continue

        source = "firewall"
        if protocol == "udp":
            if p2[6] != "block":
                continue
            detected = cfg.detect_udp
            probe = "UDP probe"
            source = "udp"
        elif protocol == "tcp" and len(p2) > flag_index:
            flags = p2[flag_index].strip()
            if flags == "S":
                detected = cfg.detect_syn
                probe = "TCP SYN probe"
            elif p2[6] == "block":
                flag_set = frozenset(flags)
                if "S" in flag_set and ("F" in flag_set or "R" in flag_set):
                    scan = "SYN" + ("+FIN" if "F" in flag_set else "") + ("+RST" if "R" in flag_set else "")
                    detected = cfg.detect_tcp_invalid
                    source = "tcp-invalid"
                else:
                    scan = {frozenset(): "NULL", frozenset("F"): "FIN", frozenset("FPU"): "XMAS"}.get(flag_set)
                    if scan is None:
                        continue
                    detected = cfg.detect_tcp_scan
                    source = "tcp-scan"
                probe = f"TCP {scan} scan (flags {flags or 'none'})"
            else:
                continue
        else:
            continue
        rotation = cfg.detect_v6_rotation and ver == "6" and protocol == "tcp" and p2[6] == "block"
        if not detected and not (cfg.detect_portscan and p2[6] == "block") and not rotation:
            continue
        destination = f"[{dst}]:{dport_int}" if ver == "6" else f"{dst}:{dport_int}"
        if p2[6] == "pass":
            if cfg.action != 'tarpit':
                continue
            target = cfg.tarpit_ip6 if ver == "6" else cfg.tarpit_ip
            if not target or dst != target:
                continue
            if cfg.tarpit_port_set and dport_int not in cfg.tarpit_port_set:
                continue
            events.append((src, "tarpit", f"tarpit knock: {probe} to {destination} on {device}", ets))
        else:
            scan_target = (dst, protocol, dport_int) if cfg.detect_portscan or rotation else None
            category = source if detected else ("portscan" if cfg.detect_portscan else "ipv6-rotation")
            events.append((src, category,
                           f"{probe} to {destination} blocked on {device}", ets, 0, scan_target))
    record_activity(c, seen, now)
    return store.record_many(cfg, c, events, pending)


def ingest_suricata(cfg, c, now, pending=None):
    events = []
    for line in read_lines(c, cfg.eve, "eve_offset"):
        try:
            e = json.loads(line)
        except Exception:
            continue
        if isinstance(e, dict) and e.get("event_type") == "alert":
            ip = e.get("src_ip")
            a = e.get("alert", {})
            if not isinstance(a, dict):
                continue
            ets = parse_ts(e.get("timestamp", ""), now)
            if ip and not rules.allowed(cfg, ip):
                try:
                    severity = int(a.get("severity", 0))
                except (TypeError, ValueError):
                    severity = 0
                if severity not in (1, 2, 3):
                    severity = 0
                try:
                    signature_id = int(a.get("signature_id", 0))
                except (TypeError, ValueError):
                    signature_id = 0
                signature = str(a.get("signature") or "Unknown signature").replace("\n", " ").replace("\r", " ")[:120]
                reason = f"Suricata alert: {signature} (SID {signature_id or 'unknown'}, severity {severity or 'unknown'})"
                destination = str(e.get("dest_ip") or "unknown")[:64]
                if ":" in destination:
                    destination = f"[{destination}]"
                try:
                    port = int(e.get("dest_port", 0))
                except (TypeError, ValueError):
                    port = 0
                protocol = str(e.get("proto") or "unknown").upper()[:16]
                reason += f"; {protocol} to {destination}:{port or 'unknown'}"
                minimum_ban = 0
                if (cfg.suricata_priority and severity and severity <= cfg.suricata_priority_severity
                        and (not cfg.suricata_priority_sids or signature_id in cfg.suricata_priority_sids)
                        and port not in cfg.protected_port_set):
                    minimum_ban = min(cfg.maxban, cfg.suricata_priority_secs * cfg.damt / cfg.dint)
                    reason += f"; priority minimum {int(minimum_ban * cfg.dint / cfg.damt)}s"
                events.append((ip, "suricata", reason, ets, minimum_ban))
    return store.record_many(cfg, c, events, pending)
