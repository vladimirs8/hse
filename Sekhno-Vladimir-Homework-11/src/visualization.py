from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
import pandas as pd

def make_charts(win_findings, dns_findings, output_dir):
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    sns.set_theme(style="whitegrid")

    def plot_top(series, title, filename, color=None):
        if series.empty:
            fig, ax = plt.subplots(figsize=(10, 4))
            ax.text(.5, .5, "No suspicious events detected", ha="center", va="center")
            ax.set_axis_off()
        else:
            counts = series.value_counts().head(10).sort_values()
            fig, ax = plt.subplots(figsize=(11, max(4, .48 * len(counts))))
            sns.barplot(x=counts.values, y=counts.index, ax=ax, color=color or "#4472C4")
            ax.set_xlabel("Number of events")
            ax.set_ylabel("")
            ax.set_title(title, weight="bold")
            for container in ax.containers:
                ax.bar_label(container, padding=3)
        fig.tight_layout()
        fig.savefig(out / filename, dpi=160, bbox_inches="tight")
        plt.close(fig)

    plot_top(win_findings["detection"] if not win_findings.empty else pd.Series(dtype=str),
             "Top suspicious WinEventLog event types", "top10_wineventlog.png", "#4472C4")
    plot_top(dns_findings["detection"] if not dns_findings.empty else pd.Series(dtype=str),
             "Top suspicious DNS detection types", "top10_dns.png", "#C55A11")

    combined = pd.concat([
        win_findings["detection"] if not win_findings.empty else pd.Series(dtype=str),
        dns_findings["detection"] if not dns_findings.empty else pd.Series(dtype=str)
    ], ignore_index=True)
    plot_top(combined, "Top 10 suspicious events (combined)", "top10_combined.png", "#548235")
