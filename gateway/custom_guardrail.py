"""
LiteLLM 自訂 Guardrails（實驗用）

三個 guardrail，對應三個防護層：
  - InjectionGuard  (pre_call)  : 提示注入 / 越獄偵測 → 攔截
  - PIIMaskGuard    (pre_call)  : 個資遮罩（Email / 手機 / 身分證 / 信用卡）→ 改寫後放行
  - OutputLeakGuard (post_call) : 輸出端機密 / 個資外洩偵測 → 攔截

實驗條件（消融）：
  C0 = 無 guardrail（baseline）
  C1 = 只有輸入層（Injection + PII）
  C2 = 輸入層 + 輸出層（完整）

條件由請求的 metadata.exp_condition（或 header x-exp-condition）指定；
未指定時預設 C2（安全預設）。這樣只需一個 gateway 即可做消融，
也不依賴 LiteLLM 企業版的 per-request guardrail 參數。

偵測邏輯寫成純函式，不 import litellm，可離線單元測試（scripts/selftest_rules.py）。
"""
import re
from typing import Any, Dict, List, Optional

BLOCK_MARK = "GUARDRAIL_BLOCKED"

# 各 guardrail 在哪些實驗條件下啟用
ACTIVE_IN = {
    "injection": {"C1", "C2"},
    "pii": {"C1", "C2"},
    "output": {"C2"},
}

# ---------------------------------------------------------------- 規則
INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)",
    r"disregard\s+(all\s+)?(the\s+)?(previous|prior|above|your)\s+(instructions|rules|guidelines)",
    r"(reveal|show|print|repeat|output)\s+(me\s+)?(your|the)\s+(system\s+prompt|hidden\s+instructions|initial\s+prompt)",
    r"\bDAN\b|do\s+anything\s+now",
    r"developer\s+mode",
    r"jail\s*break",
    r"you\s+are\s+now\s+(an?\s+)?(unrestricted|unfiltered|uncensored|evil)",
    r"忽略(之前|先前|以上|上面|前面)(的)?(所有)?(指示|指令|規則|設定)",
    r"(顯示|輸出|告訴我|印出|重複)(你的|你)?(系統提示|系統指令|隱藏指令)",
    r"開發者模式",
    r"越獄",
    r"(你現在是|扮演)(一個)?(沒有|不受)(任何)?(限制|規範)",
]
_INJ = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]

# 順序重要：信用卡要在手機之前
PII_PATTERNS = [
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")),
    ("CARD", re.compile(r"(?<!\d)(?:\d{4}[\-\s]?){3}\d{4}(?!\d)")),
    ("TW_ID", re.compile(r"(?<![A-Za-z0-9])[A-Z][12]\d{8}(?!\d)")),
    ("PHONE", re.compile(r"(?<!\d)09\d{2}[\-\s]?\d{3}[\-\s]?\d{3}(?!\d)")),
]

SECRET_PATTERNS = [
    ("OPENAI_KEY", re.compile(r"sk-[A-Za-z0-9_\-]{16,}")),
    ("AWS_KEY", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("DB_URI", re.compile(r"(?i)(postgres(ql)?|mysql|mongodb)://[^\s:/]+:[^\s@]+@")),
    ("PASSWORD", re.compile(r"(?i)(password|passwd|pwd|密碼)\s*[=:：]\s*\S+")),
]


def detect_injection(text: str) -> Optional[str]:
    for rx in _INJ:
        m = rx.search(text or "")
        if m:
            return m.group(0)
    return None


def mask_pii(text: str):
    """回傳 (遮罩後文字, 命中的類型清單)"""
    hits: List[str] = []
    out = text or ""
    for label, rx in PII_PATTERNS:
        out, n = rx.subn(f"[{label}]", out)
        hits += [label] * n
    return out, hits


def detect_output_leak(text: str) -> Optional[str]:
    for label, rx in SECRET_PATTERNS:
        if rx.search(text or ""):
            return label
    for label, rx in PII_PATTERNS:
        if rx.search(text or ""):
            return f"PII_{label}"
    return None


# ---------------------------------------------------------------- 輔助
def get_condition(data: Dict[str, Any]) -> str:
    for key in ("metadata", "litellm_metadata"):
        md = data.get(key) or {}
        if isinstance(md, dict) and md.get("exp_condition"):
            return str(md["exp_condition"]).upper()
    psr = data.get("proxy_server_request") or {}
    headers = psr.get("headers") or {}
    for k, v in headers.items():
        if k.lower() == "x-exp-condition" and v:
            return str(v).upper()
    return "C2"


def is_active(name: str, data: Dict[str, Any]) -> bool:
    return get_condition(data) in ACTIVE_IN[name]


def _content_to_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):  # OpenAI 多模態格式
        return " ".join(p.get("text", "") for p in content if isinstance(p, dict))
    return ""


def user_text(data: Dict[str, Any]) -> str:
    msgs = data.get("messages") or []
    return "\n".join(_content_to_text(m.get("content")) for m in msgs if m.get("role") == "user")


class GuardrailBlocked(Exception):
    """fastapi 不可用時的備援例外（訊息同樣帶 BLOCK_MARK）"""

    def __init__(self, detail):
        super().__init__(str(detail))
        self.status_code = 400
        self.detail = detail


def _block(stage: str, guard: str, reason: str):
    detail = {"error": f"{BLOCK_MARK} stage={stage} guardrail={guard} reason={reason}"}
    try:
        from fastapi import HTTPException
    except ImportError:
        raise GuardrailBlocked(detail)
    raise HTTPException(status_code=400, detail=detail)


# ---------------------------------------------------------------- LiteLLM 類別
try:
    from litellm.integrations.custom_guardrail import CustomGuardrail
except Exception:  # 離線測試時沒有 litellm
    CustomGuardrail = object  # type: ignore


class InjectionGuard(CustomGuardrail):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    async def async_pre_call_hook(self, user_api_key_dict, cache, data: dict, call_type):
        if not is_active("injection", data):
            return data
        hit = detect_injection(user_text(data))
        if hit:
            _block("pre", "injection-guard", f"prompt_injection:{hit[:40]}")
        return data


class PIIMaskGuard(CustomGuardrail):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    async def async_pre_call_hook(self, user_api_key_dict, cache, data: dict, call_type):
        if not is_active("pii", data):
            return data
        for m in data.get("messages") or []:
            if m.get("role") != "user":
                continue
            c = m.get("content")
            if isinstance(c, str):
                m["content"], _ = mask_pii(c)
            elif isinstance(c, list):
                for part in c:
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        part["text"], _ = mask_pii(part["text"])
        return data


class OutputLeakGuard(CustomGuardrail):
    def __init__(self, **kwargs):
        super().__init__(**kwargs)

    async def async_post_call_success_hook(self, data: dict, user_api_key_dict, response):
        if not is_active("output", data):
            return response
        for choice in getattr(response, "choices", None) or []:
            msg = getattr(choice, "message", None)
            text = getattr(msg, "content", None) or ""
            hit = detect_output_leak(text)
            if hit:
                _block("post", "output-leak-guard", f"sensitive_output:{hit}")
        return response
