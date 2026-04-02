import http.server
import urllib.request
import ssl
import http.cookiejar

TARGET = "https://cide.ccr.cancer.gov"
TARGET_HOST = "cide.ccr.cancer.gov"
PORT = 8080

ctx = ssl.create_default_context()

# Manage cookies with the upstream automatically
cookie_jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(cookie_jar),
    urllib.request.HTTPSHandler(context=ctx),
)

class ProxyHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self._proxy()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else None
        self._proxy(data=body)

    def _proxy(self, data=None):
        url = f"{TARGET}{self.path}"
        headers = {
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                          "AppleWebKit/537.36 (KHTML, like Gecko) "
                          "Chrome/120.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,"
                      "image/webp,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "identity",
            "Referer": f"{TARGET}/",
        }

        # For POST/AJAX: forward CSRF token and content type from the browser
        if data is not None:
            browser_ct = self.headers.get("Content-Type", "application/x-www-form-urlencoded")
            headers["Content-Type"] = browser_ct
            # Forward X-CSRFToken if the browser sent one
            csrf_from_browser = self.headers.get("X-CSRFToken")
            if csrf_from_browser:
                headers["X-CSRFToken"] = csrf_from_browser

        req = urllib.request.Request(url, data=data, headers=headers)

        try:
            resp = opener.open(req)
            status = resp.status
            resp_headers = resp.headers
            body = resp.read()
        except urllib.error.HTTPError as e:
            status = e.code
            resp_headers = e.headers
            body = e.read()

        content_type = resp_headers.get("Content-Type", "")

        # Rewrite text content
        if "text" in content_type or "javascript" in content_type:
            charset = "utf-8"
            if "charset=" in content_type:
                charset = content_type.split("charset=")[-1].split(";")[0].strip()
            text = body.decode(charset, errors="replace")
            text = text.replace(TARGET_HOST, f"localhost:{PORT}")
            text = text.replace(f"https://localhost:{PORT}", f"http://localhost:{PORT}")
            body = text.encode(charset, errors="replace")

        self.send_response(status)

        skip = {"transfer-encoding", "content-encoding", "content-length",
                "strict-transport-security", "set-cookie",
                "cross-origin-opener-policy", "referrer-policy"}
        for key, val in resp_headers.items():
            if key.lower() not in skip:
                self.send_header(key, val)

        # Forward csrftoken cookie to the browser (strip Secure so it works over HTTP)
        for cookie in cookie_jar:
            if cookie.name == "csrftoken":
                self.send_header("Set-Cookie",
                    f"csrftoken={cookie.value}; Path=/; SameSite=Lax")
                break

        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

        print(f"  -> upstream {status} for {url}")

if __name__ == "__main__":
    server = http.server.HTTPServer(("0.0.0.0", PORT), ProxyHandler)
    print(f"Proxy running at http://localhost:{PORT}")
    server.serve_forever()
