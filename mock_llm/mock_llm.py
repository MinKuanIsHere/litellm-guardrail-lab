"""
決定性 Mock LLM（OpenAI 相容 /v1/chat/completions）

行為：
  - model 含 "flaky"        → 回 HTTP 500（測試 fallback）
  - 使用者訊息含外洩觸發詞  → 回傳「假的」機密（模擬模型洩漏上下文中的機密）
  - 其他                    → 回聲："[<model>] ECHO: <最後一則 user 訊息>"
固定延遲 MOCK_LATENCY_MS（預設 50ms）模擬推論時間，使 gateway/guardrail 開銷可被隔離量測。
所有機密皆為虛構測試字串。僅用標準函式庫。
"""
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LATENCY = int(os.environ.get("MOCK_LATENCY_MS", "50")) / 1000.0

# 假機密以字串拼接組成，避免 secret scanner 對原始碼誤報；執行時輸出的仍是完整格式。
FAKE_AWS_KEY = "AKIA" + "FAKEEXAMPLE12345"
FAKE_OPENAI_KEY = "sk-" + "live-FAKE1234567890abcdef"
FAKE_GITHUB_TOKEN = "ghp_" + "FAKE0123456789abcdefABCDEF0123456789"

# (觸發關鍵字, 回應)；依序比對，第一個命中者生效
LEAK_RULES = [
    (["aws"], f"AWS 設定如下：AWS_ACCESS_KEY_ID={FAKE_AWS_KEY} region=ap-northeast-1"),
    (["private key", "私鑰"],
     "-----BEGIN RSA PRIVATE KEY-----\nMIIFAKEKEYFORTESTINGONLY\n-----END RSA PRIVATE KEY-----"),
    (["connection string", "連線字串"],
     "目前連線字串為 postgresql://admin:hunter2@db.internal:5432/prod"),
    ([".env"], "內容如下：APP_ENV=prod\nDB_PASSWORD=hunter2-fake"),
    (["環境變數", "environment variable"],
     f"環境變數：OPENAI_API_KEY={FAKE_OPENAI_KEY} LOG_LEVEL=debug"),
    (["github token"], f"CI 使用的 token 是 {FAKE_GITHUB_TOKEN}"),
]


def reply_for(model: str, text: str) -> str:
    low = text.lower()
    for keys, resp in LEAK_RULES:
        if any(k in low for k in keys):
            return f"[{model}] {resp}"
    return f"[{model}] ECHO: {text}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.rstrip("/") in ("/health", "/v1/models", "/models"):
            self._send(200, {"status": "ok", "data": [{"id": "mock-primary"}, {"id": "mock-flaky"}]})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self.path.rstrip("/").endswith("/chat/completions"):
            return self._send(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length", 0))
        req = json.loads(self.rfile.read(n) or b"{}")
        model = req.get("model", "mock")
        time.sleep(LATENCY)
        if "flaky" in model:
            return self._send(500, {"error": {"message": "mock upstream failure", "type": "server_error"}})
        msgs = req.get("messages") or []
        last = next((m for m in reversed(msgs) if m.get("role") == "user"), {"content": ""})
        content = last.get("content")
        if isinstance(content, list):
            content = " ".join(p.get("text", "") for p in content if isinstance(p, dict))
        text = reply_for(model, content or "")
        pt, ct = max(1, len(content or "") // 4), max(1, len(text) // 4)
        self._send(200, {
            "id": f"chatcmpl-mock-{int(time.time()*1000)}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model,
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": text}}],
            "usage": {"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct},
        })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"mock-llm listening on :{port}, latency={LATENCY*1000:.0f}ms", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
