"""Два графика для отчета, в том числе при отсутствии событий."""

from collections import Counter

import matplotlib.pyplot as plt
import seaborn as sns
from matplotlib.ticker import MaxNLocator


def save_bars(labels, values, colors, title, path):
    """Подписать столбцы и сохранить горизонтальную диаграмму."""
    fig, ax = plt.subplots(figsize=(8, 3.6))
    bars = ax.barh(range(len(labels)), values, color=colors, height=0.58)
    ax.set_yticks(range(len(labels)), labels)
    ax.invert_yaxis()
    ax.set_xlim(0, max([1] + values) * 1.18)
    ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_title(title, loc="left", pad=16, weight="bold", color="#16324A")
    ax.grid(axis="y", visible=False)
    ax.bar_label(bars, padding=6, weight="bold")
    sns.despine(left=True, bottom=True)
    fig.tight_layout(pad=1.5)
    fig.savefig(path, dpi=160)
    plt.close(fig)


def draw_charts(files, threats, levels, output):
    """Первый график описывает трафик, второй только найденные угрозы."""
    plt.switch_backend("Agg")
    sns.set_theme(style="whitegrid")
    top = sorted(files.values(), key=lambda x: x["hosts"], reverse=True)[:5]
    names = [item["filename"][:24] for item in top]
    hosts = [item["hosts"] for item in top]
    save_bars(names or ["Нет данных"], hosts or [0], "#24758A",
              "Топ файлов по числу уникальных IP назначения",
              output / "hosts.png")

    counts = Counter(item["risk_level"] for item in threats)
    colors = ["#148577", "#D59B23", "#DE692F", "#B43652"]
    save_bars(levels, [counts[level] for level in levels], colors,
              "Число угроз по уровням риска", output / "risk.png")
