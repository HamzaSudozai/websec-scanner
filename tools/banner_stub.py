#!/usr/bin/env python3
"""Local demo target: serves a page with chosen version banners so the CVE-candidate stage can be demonstrated
without installing anything. Binds to 127.0.0.1 only.

  python3 tools/banner_stub.py --server "Apache/2.4.59 (Unix) OpenSSL/3.0.2" --powered "PHP/8.3.7" --wp 6.5.2 --port 8080
  python3 main.py -u http://127.0.0.1:8080 --i-am-authorized --cve-db path/to/cveindex.db -o demo.html
"""
import argparse
import http.server

p = argparse.ArgumentParser()
p.add_argument("--server", default="nginx/1.24.0")
p.add_argument("--powered", default="")
p.add_argument("--wp", default="")
p.add_argument("--port", type=int, default=8080)
a = p.parse_args()
META = f'<meta name="generator" content="WordPress {a.wp}">' if a.wp else ""


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Server", a.server)
        if a.powered:
            self.send_header("X-Powered-By", a.powered)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(f"<html><head>{META}</head><body>demo target</body></html>".encode())

    def log_message(self, *args):
        pass


print(f"demo target on http://127.0.0.1:{a.port}  (Server: {a.server})  - Ctrl+C to stop")
http.server.HTTPServer(("127.0.0.1", a.port), Handler).serve_forever()
