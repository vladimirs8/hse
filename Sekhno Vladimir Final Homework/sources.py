"""Чтение событий Suricata и получение статистики VirusTotal."""

import json
import logging
import re
from ipaddress import ip_address

import pandas as pd
import requests


def read_log(path):
    """Сгруппировать передачи по хешу и посчитать уникальные IP."""
    rows = []
    try:
        # Читаем байты построчно, чтобы пережить ошибку кодировки.
        with path.open("rb") as stream:
            for number, line in enumerate(stream, 1):
                try:
                    event = json.loads(line)
                    if event["event_type"] != "fileinfo":
                        continue
                    info = event["fileinfo"]
                    digest = info["sha256"].lower()
                    if not re.fullmatch("[0-9a-f]{64}", digest):
                        raise ValueError
                    host = str(ip_address(event["dest_ip"]))
                    rows.append((digest, str(info["filename"]), host))
                except (KeyError, TypeError, ValueError, AttributeError):
                    logging.warning("Пропущена строка %d", number)
    except OSError as error:
        logging.warning("Ошибка чтения лога: %s", error)
    if not rows:
        logging.warning("Нет пригодных событий fileinfo")
        return {}

    table = pd.DataFrame(rows, columns=["sha256", "name", "host"])
    groups = table.groupby("sha256", sort=False).agg(
        filename=("name", "first"),
        transfers=("host", "size"),
        hosts=("host", "nunique"),
    )
    return groups.to_dict("index")


def parse_result(item):
    """Проверить идентификатор файла и число срабатываний."""
    data = item["data"]
    digest = data["id"]
    hits = data["attributes"]["last_analysis_stats"]["malicious"]
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError
    if type(hits) is not int or hits < 0:
        raise ValueError
    return digest, hits


def read_samples(path):
    """Загрузить сокращенные примеры ответов для работы без сети."""
    results = {}
    try:
        items = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(items, list):
            raise ValueError
        for item in items:
            try:
                digest, hits = parse_result(item)
                results[digest] = (hits, item["origin"])
            except (TypeError, KeyError, ValueError):
                logging.warning("Пропущен поврежденный пример VirusTotal")
    except (OSError, ValueError):
        logging.warning("Не удалось прочитать примеры VirusTotal")
    return results


def query_vt(digests, config):
    """Запросить один отчет на хеш. Сами файлы не передаются."""
    key = config["vt_api_key"]
    if not key:
        logging.warning("Нет ключа VirusTotal. Анализирую только лог")
        return {}

    results = {}
    for digest in digests:
        try:
            response = requests.get(
                f"https://www.virustotal.com/api/v3/files/{digest}",
                headers={"x-apikey": key},
                timeout=config["timeout"],
                allow_redirects=False,
            )
            if response.status_code == 429:
                logging.warning("VirusTotal: исчерпан лимит (429)")
                break
            if response.status_code in (401, 403):
                logging.warning("VirusTotal: доступ отклонен")
                break
            response.raise_for_status()
            file_id, hits = parse_result(response.json())
            if file_id != digest:
                raise ValueError
            results[digest] = (hits, "VirusTotal API")
        except requests.Timeout:
            logging.warning("Тайм-аут VirusTotal для %s", digest)
        except requests.RequestException:
            logging.warning("Нет ответа с данными для %s", digest)
        except (KeyError, TypeError, ValueError):
            logging.warning("Некорректный ответ для %s", digest)
    return results
