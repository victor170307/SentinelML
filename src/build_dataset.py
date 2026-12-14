from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import re
import pandas as pd

RAW_DIR = Path("data/raw_logs")
OUT_FILE = Path("data/processed/dataset.csv")

WEB_RE = re.compile(
    r'^(?P<ts>\S+)\s+\S+\s+nginx:\s+(?P<src_ip>\d+\.\d+\.\d+\.\d+)\s+\S+\s+\S+\s+'
    r'\[[^\]]+\]\s+"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\d+)'
)
SSH_RE = re.compile(r'^(?P<ts>\S+)\s+\S+\s+sshd\[\d+\]:\s+(?P<msg>.*)$')
SSH_IP_RE = re.compile(
    r'(?:from|by)\s+(?:(?:authenticating|invalid)\s+user\s+\S+\s+)?(\d+\.\d+\.\d+\.\d+)'
)


def parse_ts(ts_str: str) -> datetime:
    return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))


def load_attack_windows(path: Path) -> list[dict]:
    df = pd.read_csv(path)
    windows = []
    for row in df.to_dict(orient="records"):
        windows.append({
            "attack_type": row["attack_type"],
            "source_ip": row["source_ip"],
            "start": parse_ts(row["start_utc"]) - timedelta(seconds=1),
            "end": parse_ts(row["end_utc"]) + timedelta(seconds=1),
        })
    return windows


def find_attack(ts: datetime, src_ip: str, windows: list[dict]) -> str | None:
    for w in windows:
        if src_ip == w["source_ip"] and w["start"] <= ts <= w["end"]:
            return w["attack_type"]
    return None


def parse_logs(windows: list[dict]) -> pd.DataFrame:
    attacker_ips = {w["source_ip"] for w in windows}
    records = []

    web_path = RAW_DIR / "web.log"
    if web_path.exists():
        with web_path.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = WEB_RE.match(line)
                if not m:
                    continue
                ts = parse_ts(m.group("ts"))
                src_ip = m.group("src_ip")
                attack = find_attack(ts, src_ip, windows)
                if src_ip in attacker_ips and attack is None:
                    continue
                req_parts = m.group("request").split()
                path = req_parts[1] if len(req_parts) >= 2 else m.group("request")
                status = int(m.group("status"))
                records.append({
                    "timestamp": ts,
                    "src_ip": src_ip,
                    "service": "web",
                    "web_path": path,
                    "web_4xx": int(400 <= status < 500),
                    "web_bytes": int(m.group("bytes")),
                    "ssh_failed": 0,
                    "ssh_accepted": 0,
                    "ssh_preauth_closed": 0,
                    "attack_type": attack or "normal",
                })

    ssh_path = RAW_DIR / "ssh.log"
    if ssh_path.exists():
        with ssh_path.open("r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = SSH_RE.match(line)
                if not m:
                    continue
                msg = m.group("msg")
                ip_m = SSH_IP_RE.search(msg)
                if not ip_m:
                    continue
                ts = parse_ts(m.group("ts"))
                src_ip = ip_m.group(1)
                attack = find_attack(ts, src_ip, windows)
                if src_ip in attacker_ips and attack is None:
                    continue
                records.append({
                    "timestamp": ts,
                    "src_ip": src_ip,
                    "service": "ssh",
                    "web_path": None,
                    "web_4xx": 0,
                    "web_bytes": 0,
                    "ssh_failed": int(
                        "Failed password" in msg
                        or "Invalid user" in msg
                        or "authentication failure" in msg
                    ),
                    "ssh_accepted": int(
                        "Accepted password" in msg or "Accepted publickey" in msg
                    ),
                    "ssh_preauth_closed": int(
                        "[preauth]" in msg
                        or "Did not receive identification string" in msg
                        or "Connection reset" in msg
                    ),
                    "attack_type": attack or "normal",
                })

    return pd.DataFrame(records)


def build_features(events: pd.DataFrame) -> pd.DataFrame:
    events["window_start"] = pd.to_datetime(events["timestamp"], utc=True).dt.floor("min")

    rows = []
    for (window_start, src_ip), grp in events.groupby(["window_start", "src_ip"]):
        web_grp = grp[grp["service"] == "web"]
        ssh_grp = grp[grp["service"] == "ssh"]
        web_count = len(web_grp)
        web_4xx = int(web_grp["web_4xx"].sum())
        attacks = sorted({a for a in grp["attack_type"] if a != "normal"})

        rows.append({
            "window_start": window_start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "src_ip": src_ip,
            "total_events": len(grp),
            "web_requests": web_count,
            "web_4xx_count": web_4xx,
            "web_4xx_ratio": round(web_4xx / web_count, 4) if web_count else 0.0,
            "web_unique_paths": int(web_grp["web_path"].nunique()) if web_count else 0,
            "web_bytes_total": int(web_grp["web_bytes"].sum()),
            "ssh_events": len(ssh_grp),
            "ssh_failed_auth": int(ssh_grp["ssh_failed"].sum()),
            "ssh_accepted_auth": int(ssh_grp["ssh_accepted"].sum()),
            "ssh_preauth_closed": int(ssh_grp["ssh_preauth_closed"].sum()),
            "label": int(len(attacks) > 0),
            "attack_type": "+".join(attacks) if attacks else "normal",
        })

    return pd.DataFrame(rows).sort_values(["window_start", "src_ip"]).reset_index(drop=True)


def main() -> None:
    windows = load_attack_windows(RAW_DIR / "attack_windows.csv")
    events = parse_logs(windows)
    if events.empty:
        raise SystemExit("Aucun événement exploitable trouvé dans data/raw_logs/.")

    dataset = build_features(events)
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    dataset.to_csv(OUT_FILE, index=False)

    print(f"Dataset généré : {OUT_FILE} ({len(dataset)} fenêtres minute x IP)")
    cols = ["window_start", "src_ip", "web_requests", "web_4xx_count", "ssh_failed_auth", "label", "attack_type"]
    print(dataset[cols].to_string(index=False))


if __name__ == "__main__":
    main()