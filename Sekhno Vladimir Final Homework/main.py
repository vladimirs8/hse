"""Мониторинг распространения файлов по событиям Suricata."""

import argparse
import json
import logging
from pathlib import Path

import requests

from charts import draw_charts
from sources import query_vt, read_log, read_samples

ROOT = Path(__file__).resolve().parent
LEVELS = ("Низкий", "Средний", "Высокий", "Критический")


def risk_score(hosts, hits):
    """За повторную передачу на тот же IP баллы не добавляются."""
    spread = min(40, 10 * max(0, hosts - 1))
    detections = min(60, 12 * (hits or 0))
    return spread + detections


def risk_level(score, thresholds):
    """Каждый достигнутый порог повышает уровень на одну ступень."""
    return LEVELS[sum(score >= limit for limit in thresholds)]


def analyze(files, results, config):
    """Сопоставить два источника по SHA-256 и отобрать угрозы."""
    threats = []
    # При отсутствии лога можно оценить доступные отчеты отдельно.
    for digest in files or results:
        info = files.get(digest, {})
        hosts = info.get("hosts", 0)
        hits, origin = results.get(digest, (None, "нет данных"))
        reasons = []
        if hosts >= config["min_hosts"]:
            reasons.append("Распространение на несколько IP")
        if hits:
            reasons.append("Срабатывания VirusTotal")
        if not reasons:
            continue
        score = risk_score(hosts, hits)
        threats.append({
            "sha256": digest,
            "filename": info.get("filename"),
            "hosts": info.get("hosts"),
            "transfers": info.get("transfers"),
            "malicious": hits,
            "source": origin,
            "reasons": reasons,
            "risk_score": score,
            "risk_level": risk_level(score, config["thresholds"]),
        })
    return sorted(threats, key=lambda row: row["risk_score"], reverse=True)


def notify(message, config):
    """Отправить уведомление без записи токена в журнал."""
    token = config["telegram_token"]
    chat = config["telegram_chat_id"]
    if not token or not chat:
        return "Telegram отключен или не настроен"
    try:
        response = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat, "text": message},
            timeout=config["timeout"],
            allow_redirects=False,
        )
        response.raise_for_status()
        if response.json()["ok"] is True:
            return "Telegram доставлено"
    except (requests.RequestException, KeyError, TypeError, ValueError):
        logging.warning("Не удалось отправить уведомление Telegram")
    return "Ошибка Telegram"


def respond(row, config):
    """Выбрать действие. Блокировка всегда остается имитацией."""
    level = row["risk_level"]
    message = f"{level} риск ({row['risk_score']}) | SHA-256 {row['sha256']}"
    logging.info(message)
    if level == "Низкий":
        return "Запись в журнал"
    if level == "Средний":
        print("Проверить вручную |", message)
        return "Предупреждение в консоли"

    action = "Уведомление"
    if level == "Критический":
        action = "Имитация блокировки по SHA-256 и уведомление"
    print(action, "|", message)
    status = notify(message, config)
    logging.info("%s | %s", action, status)
    return f"{action} | {status}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", type=Path, help="Путь к логу Suricata")
    parser.add_argument("--min-hosts", type=int, help="Порог числа IP")
    parser.add_argument("--output", type=Path, help="Каталог результатов")
    parser.add_argument("--live", action="store_true", help="Запросить API")
    parser.add_argument("--telegram", action="store_true",
                        help="Разрешить отправку сообщений в Telegram")
    args = parser.parse_args()

    try:
        path = ROOT / "config.example.json"
        config = json.loads(path.read_text(encoding="utf-8-sig"))
        local = ROOT / "config.json"
        if local.exists():
            config.update(json.loads(local.read_text(encoding="utf-8-sig")))
        if args.min_hosts is not None:
            config["min_hosts"] = args.min_hosts
        low, middle, high = config["thresholds"]
        if not 0 < low < middle < high <= 100:
            parser.error("Нужны три возрастающих порога от 1 до 100")
        if config["min_hosts"] < 2 or config["timeout"] <= 0:
            parser.error("Нужно минимум два IP и положительный тайм-аут")
        log_path = args.log or ROOT / config["log"]
        folder = "private_output" if args.live or args.log else "output"
        output = args.output or ROOT / config[folder]
        output.mkdir(parents=True, exist_ok=True)
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.error(f"Проверьте настройки и пути ({type(error).__name__})")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.FileHandler(output / "monitor.log", mode="a",
                                      encoding="utf-8")],
    )
    console = logging.StreamHandler()
    console.setLevel(logging.WARNING)
    logging.getLogger().addHandler(console)
    mode = "live" if args.live else "demo"
    logging.info("Начало анализа | %s", mode)
    files = read_log(log_path)
    if args.live:
        # Сначала проверяем наиболее распространенные файлы.
        digests = sorted(files, key=lambda x: -files[x]["hosts"])
        if not digests:
            digests = config["fallback_hashes"]
        results = query_vt(digests, config)
    else:
        results = read_samples(ROOT / config["samples"])
    if not args.telegram:
        config["telegram_token"] = ""

    missing = len(files.keys() - results.keys())
    if missing:
        logging.warning("Файлов без данных VirusTotal: %d", missing)
    threats = analyze(files, results, config)
    for row in threats:
        row["action"] = respond(row, config)
    report = {
        "mode": mode,
        "min_hosts": config["min_hosts"],
        "thresholds": config["thresholds"],
        "unique_files": len(files),
        "matched": len(files.keys() & results.keys()),
        "threat_count": len(threats),
        "threats": threats,
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    (output / "report.json").write_text(text + "\n", encoding="utf-8")
    draw_charts(files, threats, LEVELS, output)
    summary = (f"Режим {mode} | Файлов в логе {len(files)} | "
               f"Совпадений {report['matched']} | Угроз {len(threats)}")
    print(summary)
    print("Результаты сохранены в", output)
    logging.info("%s | Отчет и графики сохранены", summary)


if __name__ == "__main__":
    main()
