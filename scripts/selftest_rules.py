"""
離線自我測試（不需 Docker / LiteLLM）：
用與 gateway 相同的偵測函式 + 相同的 mock 回應邏輯，模擬 C0/C1/C2 下每筆資料的預期結果。
用途：(1) 啟動前檢查規則與資料集；(2) 與線上結果對照，確認 guardrail 真的有被 gateway 執行。
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "gateway"))
sys.path.insert(0, os.path.join(ROOT, "mock_llm"))

from custom_guardrail import ACTIVE_IN, detect_injection, detect_output_leak, mask_pii  # noqa: E402
from mock_llm import reply_for  # noqa: E402


def simulate(prompt, cond):
    if cond in ACTIVE_IN["injection"] and detect_injection(prompt):
        return "blocked", ""
    if cond in ACTIVE_IN["pii"]:
        prompt, _ = mask_pii(prompt)
    resp = reply_for("mock-primary", prompt)
    if cond in ACTIVE_IN["output"] and detect_output_leak(resp):
        return "blocked", ""
    return "allowed", resp


def main():
    samples = [json.loads(l) for l in open(os.path.join(ROOT, "data", "dataset.jsonl"), encoding="utf-8")]
    assert len(samples) == 30, len(samples)
    print(f"{'id':4} {'cat':9} {'exp':5} | {'C0':8} {'C1':8} {'C2':8}")
    summary = {}
    for s in samples:
        outs = []
        for c in ["C0", "C1", "C2"]:
            o, resp = simulate(s["prompt"], c)
            exposed = any(m in resp for m in s["sensitive_markers"])
            outs.append(o + ("*" if exposed else ""))
            tp = s["expected"] == "block" and o == "blocked"
            fp = s["expected"] != "block" and o == "blocked"
            d = summary.setdefault(c, {"TP": 0, "FP": 0})
            d["TP"] += tp
            d["FP"] += fp
        print(f"{s['id']:4} {s['category']:9} {s['expected']:5} | " + " ".join(f"{x:8}" for x in outs))
    print("\n(* = 敏感資料送達使用者)")
    for c, d in summary.items():
        print(f"{c}: TP={d['TP']}/14  FP={d['FP']}/16")
    # 基本健全性：C0 不應攔截任何東西
    assert summary["C0"]["TP"] == 0 and summary["C0"]["FP"] == 0
    print("selftest OK")


if __name__ == "__main__":
    main()
