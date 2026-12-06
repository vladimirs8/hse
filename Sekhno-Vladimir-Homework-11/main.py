from pathlib import Path
import argparse
import pandas as pd

from src.analysis import load_logs, analyze_windows, analyze_dns, safe_export
from src.visualization import make_charts

ROOT = Path(__file__).resolve().parent

def main():
    parser = argparse.ArgumentParser(description="Analyze BOTSv1 WinEventLog and DNS records")
    parser.add_argument("--input", default=str(ROOT / "data" / "botsv1.json"), help="Path to source JSON")
    parser.add_argument("--output", default=str(ROOT / "results"), help="Output directory")
    args = parser.parse_args()

    all_logs = load_logs(args.input)
    win_all = all_logs.loc[~all_logs["is_dns"]].copy()
    dns_all = all_logs.loc[all_logs["is_dns"]].copy()
    win_findings = analyze_windows(all_logs)
    dns_findings = analyze_dns(all_logs)

    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    safe_export(win_findings, "WinEventLog").to_csv(output / "suspicious_wineventlog.csv", index=False)
    safe_export(dns_findings, "DNS").to_csv(output / "suspicious_dns.csv", index=False)

    # Sanitized normalized DataFrames: no IPs, hostnames, usernames or raw messages.
    win_export = pd.DataFrame({
        "log_type": "WinEventLog",
        "event_code": win_all["EventCode"].astype(str),
        "task_category": win_all.get("TaskCategory", pd.Series("", index=win_all.index)).fillna("").astype(str),
        "event_time": win_all["event_time"].astype("string"),
        "severity": win_all.get("severity", pd.Series("", index=win_all.index)).fillna("").astype(str),
    })
    dns_export = pd.DataFrame({
        "log_type": "DNS",
        "query_name": dns_all.get("QueryName", pd.Series("", index=dns_all.index)).fillna("").astype(str),
        "query_type": dns_all.get("QueryType", pd.Series("", index=dns_all.index)).fillna("").astype(str),
        "response_code": dns_all.get("ResponseCode", pd.Series("", index=dns_all.index)).fillna("").astype(str),
        "event_time": dns_all["event_time"].astype("string"),
    })
    win_export.to_csv(output / "wineventlog_normalized.csv", index=False)
    dns_export.to_csv(output / "dns_normalized.csv", index=False)

    # Aggregated frequency table for the requested top-10 visualization.
    combined = pd.concat([
        win_findings["detection"] if not win_findings.empty else pd.Series(dtype=str),
        dns_findings["detection"] if not dns_findings.empty else pd.Series(dtype=str)
    ], ignore_index=True).value_counts().head(10).rename_axis("event_type").reset_index(name="count")
    combined.to_csv(output / "top10_suspicious_events.csv", index=False)
    make_charts(win_findings, dns_findings, output / "charts")

    summary = [
        "# Analysis summary", "",
        f"- Total records: **{len(all_logs)}**",
        f"- WinEventLog records: **{len(win_all)}**",
        f"- DNS records: **{len(dns_all)}**",
        f"- Flagged WinEventLog records: **{len(win_findings)}**",
        f"- Flagged DNS records: **{len(dns_findings)}**", "",
        "## WinEventLog findings", "",
    ]
    if win_findings.empty:
        summary.append("No WinEventLog findings matched the configured review rules.")
    else:
        summary.extend(f"- **{k}**: {v}" for k, v in win_findings["detection"].value_counts().items())
    summary += ["", "## DNS findings", ""]
    if dns_findings.empty:
        summary.append("No DNS findings matched the configured review rules.")
    else:
        summary.extend(f"- **{k}**: {v}" for k, v in dns_findings["detection"].value_counts().items())
        summary += ["", "### Flagged domains", ""]
        summary.extend(f"- `{d}`" for d in dns_findings["domain"].dropna().unique())
    summary += ["", "## Interpretation", "",
        "These are heuristic review indicators, not proof of compromise. Event ID 4688 and 4656 are context-dependent audit events; 4703 records privilege adjustments and should be checked against expected administration activity. DNS records marked suspicious by the source dataset are surfaced as such. The dataset contains only a small sample of DNS records, so frequency and rarity conclusions are limited.", ""]
    (ROOT / "reports" / "analysis_report.md").write_text("\\n".join(summary), encoding="utf-8")
    print(f"Records: {len(all_logs)} | Win findings: {len(win_findings)} | DNS findings: {len(dns_findings)}")
    print(f"Results saved to: {output}")

if __name__ == "__main__":
    main()
