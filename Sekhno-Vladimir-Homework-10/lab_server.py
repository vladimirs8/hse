#!/usr/bin/env python3
"""Локальный учебный сервер, имитирующий небезопасную обработку пути.

Слушает исключительно loopback-интерфейс и читает файлы только из lab_data/.
Не является Apache и не воспроизводит его реализацию полностью.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import unquote
import os

HOST = "127.0.0.1"
PORT = 8080
BASE_DIR = Path(__file__).resolve().parent / "lab_data"
DOCROOT = BASE_DIR / "www"


class LabHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        # Имитация некорректной нормализации: декодируем URL-путь,
        # после чего объединяем его с корнем веб-каталога.
        decoded_path = unquote(self.path.split("?", 1)[0])
        relative_path = decoded_path.lstrip("/")
        candidate = (DOCROOT / relative_path).resolve()

        # Жёсткая песочница: никакие файлы за пределами lab_data не читаются.
        try:
            candidate.relative_to(BASE_DIR.resolve())
        except ValueError:
            self.send_error(403, "Outside the lab sandbox")
            return

        if not candidate.is_file():
            self.send_error(404, "Not found in lab sandbox")
            return

        data = candidate.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        print("[LAB-HTTP] " + (fmt % args))


def main():
    if not (BASE_DIR / "lab-secret.txt").exists():
        raise SystemExit("Не найден lab_data/lab-secret.txt")
    server = HTTPServer((HOST, PORT), LabHandler)
    print(f"[LAB] Учебный сервер запущен: http://{HOST}:{PORT}")
    print("[LAB] Это локальная имитация, не Apache.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[LAB] Сервер остановлен.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
