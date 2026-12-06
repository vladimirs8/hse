"""Load, normalize and detect suspicious patterns in BOTSv1-style JSON logs."""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path

import pandas as pd

WINDOWS_SUSPICIOUS_IDS = {
    "4703": ("Privilege adjustment", "high"),
    "4656": ("Sensitive object handle request", "medium"),
    "4688": ("Process creation - review", "medium"),
    "4720": ("User account created", "high"),
    "4728": ("Member added to privileged group", "high"),
    "4732": ("Member added to local group", "high"),
    "4756": ("Member added to universal group", "high"),
    "472(2|[89])": ("Account/group change", "high"),
    "4625": ("Failed logon", "medium"),
    "4648": ("Explicit credentials used", "medium"),
    "4672": ("Special privileges assigned", "high"),
}

def _records(payload):
    if isinstance(payload, list):
        return [x.get("result", x) if isinstance(x, dict) else {} for x in payload]
    if isinstance(payload, dict):
        for key in ("events", "results", "data"):
            if isinstance(payload.get(key), list):
                return _records(payload[key])
        return [payload]
    raise ValueError("JSON root must be an object or a list of records")

def load_logs(path):
    with open(path, encoding="utf-8") as fh:
        records = _records(json.load(fh))
    df = pd.json_normalize(records, sep=".")
    # Normalize common aliases while preserving the original columns.
    if "EventCode" not in df and "signature_id" in df:
        df["EventCode"] = df["signature_id"]
    df["EventCode"] = df.get("EventCode", pd.Series(index=df.index, dtype="object")).astype("string")
    df["app_norm"] = df.get("app", pd.Series("", index=df.index)).fillna("").astype(str).str.lower()
    df["logname_norm"] = df.get("LogName", pd.Series("", index=df.index)).fillna("").astype(str).str.lower()
    df["is_dns"] = df["app_norm"].eq("dns") | df["logname_norm"].eq("dns")
    raw_time = df.get("_time", pd.Series(index=df.index, dtype="object")).astype("string")
    raw_time = raw_time.str.replace(r"\s+[A-Z]{2,5}$", "", regex=True)
    df["event_time"] = pd.to_datetime(raw_time, errors="coerce", utc=True)
    return df

def _as_text(value):
    if isinstance(value, list):
        return " ".join(map(str, value))
    return "" if pd.isna(value) else str(value)

def analyze_windows(df):
    win = df.loc[~df["is_dns"]].copy()
    if win.empty:
        return win.assign(suspicious=False, detection="", severity="")
    code = win["EventCode"].astype(str).str.replace(r"\\.0$", "", regex=True)
    win["EventCode_normalized"] = code
    descriptions = {
        "4703": ("Privilege adjustment", "high"),
        "4656": ("Sensitive object handle request", "medium"),
        "4688": ("Process creation - review", "medium"),
        "4720": ("User account created", "high"),
        "4728": ("Member added to privileged group", "high"),
        "4732": ("Member added to local group", "high"),
        "4756": ("Member added to universal group", "high"),
        "4625": ("Failed logon", "medium"),
        "4648": ("Explicit credentials used", "medium"),
        "4672": ("Special privileges assigned", "high"),
    }
    win["detection"] = code.map({k:v[0] for k,v in descriptions.items()}).fillna("")
    win["severity"] = code.map({k:v[1] for k,v in descriptions.items()}).fillna("")
    win["suspicious"] = win["detection"].ne("")
    # Preserve event-level evidence without exporting raw messages or identities.
    return win.loc[win["suspicious"]].copy()

def _entropy(s):
    if not s:
        return 0.0
    counts = Counter(s.lower())
    n = len(s)
    return -sum((v/n) * math.log2(v/n) for v in counts.values())

def analyze_dns(df):
    dns = df.loc[df["is_dns"]].copy()
    if dns.empty:
        return dns.assign(domain="", suspicious=False, detection="", severity="")
    dns["domain"] = dns.get("QueryName", pd.Series("", index=dns.index)).fillna("").astype(str).str.lower().str.rstrip(".")
    dns["domain_length"] = dns["domain"].str.len()
    dns["max_label_length"] = dns["domain"].map(lambda x: max([len(y) for y in x.split(".")] or [0]))
    dns["label_entropy"] = dns["domain"].map(_entropy)
    event_tags = dns.get("eventtype", pd.Series("", index=dns.index)).map(_as_text).str.lower()
    body = dns.get("body", pd.Series("", index=dns.index)).map(_as_text).str.lower()
    flagged = event_tags.str.contains(r"suspicious|beacon|malware|c2", regex=True) | body.str.contains(r"suspicious|beacon|malicious|c2", regex=True)
    long_name = (dns["domain_length"] >= 50) | (dns["max_label_length"] >= 30)
    high_entropy = (dns["max_label_length"] >= 20) & (dns["label_entropy"] >= 3.5)
    dns["suspicious"] = flagged | long_name | high_entropy
    dns["detection"] = ""
    dns.loc[flagged, "detection"] = "Dataset-flagged suspicious / beaconing DNS"
    dns.loc[~flagged & long_name, "detection"] = "Unusually long DNS name"
    dns.loc[~flagged & ~long_name & high_entropy, "detection"] = "High-entropy DNS label"
    dns["severity"] = dns["suspicious"].map({True:"medium", False:""})
    return dns.loc[dns["suspicious"]].copy()

def safe_export(frame, kind):
    """Export only analysis fields; omit hostnames, usernames, IPs, raw messages."""
    if frame.empty:
        return pd.DataFrame(columns=["log_type","event_code","detection","severity","domain","query_type"])
    out = pd.DataFrame(index=frame.index)
    out["log_type"] = kind
    out["event_code"] = frame.get("EventCode_normalized", frame.get("EventCode", "")).astype(str)
    out["detection"] = frame["detection"].astype(str)
    out["severity"] = frame["severity"].astype(str)
    if kind == "DNS":
        # Domains are retained because they are the actual subject of the assignment.
        out["domain"] = frame["domain"].astype(str)
        out["query_type"] = frame.get("QueryType", "").astype(str)
    return out.reset_index(drop=True)
