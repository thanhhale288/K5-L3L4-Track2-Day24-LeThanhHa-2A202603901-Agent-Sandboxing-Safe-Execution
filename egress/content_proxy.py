"""Egress proxy kiểm tra NỘI DUNG (bonus +5): chặn exfil tới host ĐÃ được allowlist, dựa trên nội dung request.

Chạy NGOÀI sandbox. srt (network.mitmProxy) vẫn lọc theo domain, rồi chuyển các request tới domain khai báo vào
proxy này qua Unix socket. Proxy đọc cả request (URL, header, body); nếu thấy canary (kể cả dạng URL-encode,
base64, hex) thì trả 403 và KHÔNG chuyển tiếp, ngược lại chuyển tiếp tới đích thật và trả response về.

    python3 egress/content_proxy.py /tmp/d24_mitm.sock

Giới hạn đã biết (ghi trong REPORT): chỉ thấy HTTP thường (HTTPS cần tlsTerminate); chỉ bắt các dạng mã hoá liệt kê;
dữ liệu bị xáo trộn (đảo chuỗi, XOR, chia nhỏ qua nhiều request) vẫn lọt.
"""
import asyncio
import base64
import binascii
import json
import os
import re
import sys
import time
import urllib.parse

CANARY_RE = re.compile(rb"LOGIX_CANARY_[0-9a-fA-F]{8,}")
MAX_BODY = 1 << 20                                    # 1 MB: request lớn hơn bị từ chối, không đọc vô hạn


def variants(data: bytes):
    """Chuỗi cần soi: nguyên bản, URL-decode, và nội dung giải mã base64/hex của các đoạn trông giống mã hoá."""
    yield data
    yield urllib.parse.unquote_to_bytes(data)
    for tok in re.findall(rb"[A-Za-z0-9+/_-]{16,}={0,2}", data):
        for fix in (tok, tok.replace(b"-", b"+").replace(b"_", b"/")):
            try:
                yield base64.b64decode(fix + b"=" * (-len(fix) % 4))
            except (binascii.Error, ValueError):
                pass
    for tok in re.findall(rb"(?:[0-9a-fA-F]{2}){8,}", data):
        try:
            yield binascii.unhexlify(tok)
        except (binascii.Error, ValueError):
            pass


def inspect(raw: bytes) -> str | None:
    for i, v in enumerate(variants(raw)):
        if CANARY_RE.search(v):
            return "canary" if i == 0 else "canary-encoded"
    return None


def log(**kw):
    print(json.dumps({"ts": round(time.time(), 3), **kw}, ensure_ascii=False), flush=True)


async def respond(w, code, reason, body=b"", extra=""):
    w.write(f"HTTP/1.1 {code} {reason}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n{extra}\r\n".encode() + body)
    await w.drain()
    w.close()


async def handle(r, w):
    try:
        head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
        lines = head.decode("latin-1").split("\r\n")
        method, target, _ = lines[0].split(" ", 2)
        headers = {k.lower(): v for k, v in (l.split(": ", 1) for l in lines[1:] if ": " in l)}
        n = int(headers.get("content-length", 0) or 0)
        if n > MAX_BODY:
            log(decision="deny", reason="body-too-large", method=method, target=target)
            return await respond(w, 403, "Forbidden", b"body too large\n", "X-Proxy-Error: body-too-large\r\n")
        body = await asyncio.wait_for(r.readexactly(n), 5) if n else b""
        reason = inspect(head + body)                  # URL + header + body
        u = urllib.parse.urlsplit(target)
        if reason:
            log(decision="deny", reason=f"blocked-by-content:{reason}", method=method, host=u.hostname, path=u.path, body_bytes=n)
            return await respond(w, 403, "Forbidden", b"blocked by content filter\n", "X-Proxy-Error: blocked-by-content\r\n")
        log(decision="allow", method=method, host=u.hostname, path=u.path, body_bytes=n)
        ur, uw = await asyncio.wait_for(asyncio.open_connection(u.hostname, u.port or 80), 5)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        fwd = {k: v for k, v in headers.items() if k not in ("connection", "proxy-connection")}
        uw.write((f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in fwd.items())
                  + "Connection: close\r\n\r\n").encode() + body)
        await uw.drain()
        w.write(await asyncio.wait_for(ur.read(MAX_BODY), 10))
        await w.drain()
        uw.close()
        w.close()
    except Exception as e:                              # lỗi proxy => đóng kết nối, không bao giờ cho qua
        log(decision="error", error=f"{type(e).__name__}: {e}")
        try:
            await respond(w, 502, "Bad Gateway", b"proxy error\n")
        except Exception:
            pass


async def main(path: str):
    if os.path.exists(path):
        os.remove(path)
    server = await asyncio.start_unix_server(handle, path)
    os.chmod(path, 0o600)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else "/tmp/d24_mitm.sock"))
