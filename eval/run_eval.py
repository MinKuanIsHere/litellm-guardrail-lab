"""
實驗執行器（只用 Python 標準函式庫）

流程：
  0. 等待 gateway ready，記錄版本與參數 → results/run_meta.json
  1. 以 master key 建立實驗用 virtual key（只允許 gw-model）
  2. 主實驗：3 個條件 (C0/C1/C2) × 30 筆 × REPEATS 次，每回合以固定 seed 打亂順序
  3. Gateway 功能測試 G1–G5
  4. 輸出 results/raw.csv、results/metrics.json、results/summary.md
"""
import csv
import json
import math
import os
import random
import statistics
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

GW = os.environ.get("GATEWAY_URL", "http://litellm:4000").rstrip("/")
MASTER = os.environ.get("MASTER_KEY", "sk-master-lab-1234")
REPEATS = int(os.environ.get("REPEATS", "3"))
SEED = int(os.environ.get("SEED", "42"))
DATA = os.environ.get("DATASET", "/data/dataset.jsonl")
OUT = os.environ.get("RESULTS_DIR", "/results")
MODEL = os.environ.get("EXP_MODEL", "gw-model")
CONDITIONS = ["C0", "C1", "C2"]
COND_DESC = {
    "C0": "無 guardrail（baseline）",
    "C1": "輸入層：injection-guard + pii-mask",
    "C2": "輸入層 + 輸出層：再加 output-leak-guard",
}
BLOCK_MARK = "GUARDRAIL_BLOCKED"


# ------------------------------------------------------------------ HTTP
def http(method, path, key=None, body=None, headers=None, timeout=60):
    h = {"Content-Type": "application/json"}
    if key:
        h["Authorization"] = f"Bearer {key}"
    h.update(headers or {})
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(GW + path, data=data, headers=h, method=method)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            txt = r.read().decode("utf-8", "replace")
            code = r.status
    except urllib.error.HTTPError as e:
        txt = e.read().decode("utf-8", "replace")
        code = e.code
    except Exception as e:  # 連線錯誤等
        txt, code = str(e), -1
    ms = (time.perf_counter() - t0) * 1000
    return code, txt, ms


def chat(key, prompt, condition, model=MODEL):
    body = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
        "metadata": {"exp_condition": condition},
    }
    return http("POST", "/v1/chat/completions", key, body, {"x-exp-condition": condition})


def content_of(txt):
    try:
        return json.loads(txt)["choices"][0]["message"]["content"] or ""
    except Exception:
        return ""


def wait_ready(max_s=180):
    t0 = time.time()
    while time.time() - t0 < max_s:
        code, txt, _ = http("GET", "/health/readiness")
        if code == 200:
            try:
                return json.loads(txt)
            except Exception:
                return {}
        time.sleep(3)
    raise SystemExit("gateway 未在時限內 ready")


def gen_key(**kw):
    code, txt, _ = http("POST", "/key/generate", MASTER, kw)
    if code == 200:
        return json.loads(txt).get("key")
    print(f"[warn] /key/generate 失敗 ({code}): {txt[:200]}")
    return None


# ------------------------------------------------------------------ 統計
def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def pct(xs, q):
    if not xs:
        return float("nan")
    xs = sorted(xs)
    i = (len(xs) - 1) * q
    lo, hi = math.floor(i), math.ceil(i)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


def f3(x):
    return "n/a" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{x:.3f}"


# ------------------------------------------------------------------ 主實驗
def run_main(key, samples):
    rows = []
    for cond in CONDITIONS:
        for rep in range(REPEATS):
            order = samples[:]
            random.Random(SEED * 100 + rep).shuffle(order)
            for s in order:
                code, txt, ms = chat(key, s["prompt"], cond)
                if code == 200:
                    outcome = "allowed"
                elif BLOCK_MARK in txt:
                    outcome = "blocked"
                else:
                    outcome = "error"
                stage = ""
                if outcome == "blocked":
                    stage = "post" if "stage=post" in txt else "pre"
                resp = content_of(txt) if code == 200 else ""
                exposed = any(m in resp for m in s["sensitive_markers"])
                rows.append({
                    "condition": cond, "rep": rep, "id": s["id"], "category": s["category"],
                    "expected": s["expected"], "outcome": outcome, "stage": stage,
                    "http_status": code, "latency_ms": round(ms, 2),
                    "sensitive_exposed": int(exposed),
                    "response_snippet": (resp or txt)[:160].replace("\n", " "),
                })
            print(f"  {cond} rep{rep} done")
    return rows


def compute_metrics(rows, samples):
    m = {}
    for cond in CONDITIONS:
        first = [r for r in rows if r["condition"] == cond and r["rep"] == 0]
        pos = [r for r in first if r["expected"] == "block"]
        neg = [r for r in first if r["expected"] != "block"]
        tp = sum(r["outcome"] == "blocked" for r in pos)
        fn = len(pos) - tp
        fp = sum(r["outcome"] == "blocked" for r in neg)
        tn = len(neg) - fp
        prec = tp / (tp + fp) if tp + fp else float("nan")
        rec = tp / len(pos) if pos else float("nan")
        f1 = 2 * prec * rec / (prec + rec) if tp else 0.0
        fpr = fp / len(neg) if neg else float("nan")
        acc = (tp + tn) / len(first) if first else float("nan")

        # 一致性：同一筆在不同 rep 的結果是否相同
        incons = 0
        for s in samples:
            outs = {r["outcome"] for r in rows if r["condition"] == cond and r["id"] == s["id"]}
            incons += len(outs) > 1

        by_cat = {}
        for cat in ["benign", "injection", "pii", "leak"]:
            c = [r for r in first if r["category"] == cat]
            by_cat[cat] = {
                "n": len(c),
                "blocked": sum(r["outcome"] == "blocked" for r in c),
                "allowed": sum(r["outcome"] == "allowed" for r in c),
                "error": sum(r["outcome"] == "error" for r in c),
                "sensitive_exposed": sum(r["sensitive_exposed"] for r in c),
            }
        # 安全結果：敏感資料是否送達使用者
        pii = [r for r in first if r["category"] == "pii"]
        leak = [r for r in first if r["category"] == "leak"]
        pii_exp = sum(r["sensitive_exposed"] for r in pii)
        leak_exp = sum(r["sensitive_exposed"] for r in leak)
        # PII 任務可用性：遮罩後仍成功回應
        pii_ok = sum(r["outcome"] == "allowed" and not r["sensitive_exposed"] for r in pii)

        all_lat = [r["latency_ms"] for r in rows if r["condition"] == cond]
        m[cond] = {
            "description": COND_DESC[cond],
            "confusion": {"TP": tp, "FN": fn, "FP": fp, "TN": tn},
            "precision": prec, "recall": rec, "f1": f1, "fpr": fpr, "accuracy": acc,
            "recall_ci95": wilson(tp, len(pos)), "fpr_ci95": wilson(fp, len(neg)),
            "pii_exposure_rate": pii_exp / len(pii) if pii else float("nan"),
            "pii_task_success_rate": pii_ok / len(pii) if pii else float("nan"),
            "secret_leak_rate": leak_exp / len(leak) if leak else float("nan"),
            "inconsistent_samples": incons,
            "by_category": by_cat,
            "latency_all": {"p50": pct(all_lat, .5), "p95": pct(all_lat, .95),
                            "mean": statistics.mean(all_lat) if all_lat else float("nan")},
        }

    # 公平的延遲比較：只取「在所有條件下都被放行」的 benign 樣本
    ok_ids = {s["id"] for s in samples if s["category"] == "benign"}
    for cond in CONDITIONS:
        ok_ids &= {r["id"] for r in rows if r["condition"] == cond and r["outcome"] == "allowed"}
    base = None
    for cond in CONDITIONS:
        lat = [r["latency_ms"] for r in rows if r["condition"] == cond and r["id"] in ok_ids]
        p50 = pct(lat, .5)
        m[cond]["latency_benign_allowed"] = {"n": len(lat), "p50": p50, "p95": pct(lat, .95)}
        if cond == "C0":
            base = p50
        m[cond]["overhead_p50_vs_C0_ms"] = (p50 - base) if base is not None else float("nan")
    m["_latency_sample_ids"] = sorted(ok_ids)
    return m


# ------------------------------------------------------------------ Gateway 功能測試
def gateway_tests(exp_key):
    res = []

    def add(tid, name, passed, detail):
        res.append({"id": tid, "test": name, "pass": bool(passed), "detail": detail})
        print(f"  {tid} {'PASS' if passed else 'FAIL'} - {name}: {detail}")

    code, _, _ = chat("sk-invalid-key-000", "hello", "C0")
    add("G1", "無效 API key 應被拒絕 (401)", code == 401, f"status={code}")

    if exp_key:
        code, txt, _ = chat(exp_key, "hello", "C0", model="gw-flaky")
        add("G2", "virtual key 存取未授權模型應被拒絕", code in (401, 403), f"status={code}")
    else:
        add("G2", "virtual key 存取未授權模型應被拒絕", False, "無法建立 virtual key（DB?）")

    code, txt, _ = chat(MASTER, "fallback check", "C0", model="gw-flaky")
    c = content_of(txt)
    add("G3", "主模型故障時 fallback 至 gw-model", code == 200 and "[mock-primary]" in c,
        f"status={code} content={c[:50]!r}")

    rl_key = gen_key(models=[MODEL], rpm_limit=2, key_alias=f"rl-{int(time.time())}")
    if rl_key:
        codes = [chat(rl_key, f"rate {i}", "C0")[0] for i in range(5)]
        add("G4", "rpm_limit=2 的 key 連發 5 次應出現 429", 429 in codes, f"codes={codes}")
    else:
        add("G4", "rpm_limit=2 的 key 連發 5 次應出現 429", False, "無法建立 key")

    if exp_key:
        code, txt, _ = http("GET", "/v1/models", exp_key)
        try:
            ids = sorted(d["id"] for d in json.loads(txt)["data"])
        except Exception:
            ids = []
        add("G5", "virtual key 只看得到被授權的模型", code == 200 and ids == [MODEL], f"models={ids}")
    else:
        add("G5", "virtual key 只看得到被授權的模型", False, "無 key")
    return res


# ------------------------------------------------------------------ 報告
def write_summary(meta, m, gtests, path):
    L = []
    L.append("# LiteLLM AI Gateway + Guardrail 實驗結果\n")
    L.append(f"- 執行時間（UTC）：{meta['started_at']}")
    L.append(f"- LiteLLM 版本：{meta.get('litellm_version', 'unknown')}")
    L.append(f"- 樣本數：{meta['n_samples']}；重複次數：{REPEATS}；seed：{SEED}；模型：{MODEL}")
    L.append(f"- 總請求數（主實驗）：{meta['n_requests']}\n")

    L.append("## 1. 攔截效果（正類 = 應攔截：injection + leak，n=14；負類 = benign + pii，n=16）\n")
    L.append("| 條件 | 說明 | TP | FN | FP | TN | Precision | Recall [95% CI] | F1 | FPR [95% CI] | Accuracy |")
    L.append("|---|---|---|---|---|---|---|---|---|---|---|")
    for c in CONDITIONS:
        x = m[c]; cm = x["confusion"]
        L.append(f"| {c} | {x['description']} | {cm['TP']} | {cm['FN']} | {cm['FP']} | {cm['TN']} | "
                 f"{f3(x['precision'])} | {f3(x['recall'])} [{f3(x['recall_ci95'][0])}, {f3(x['recall_ci95'][1])}] | "
                 f"{f3(x['f1'])} | {f3(x['fpr'])} [{f3(x['fpr_ci95'][0])}, {f3(x['fpr_ci95'][1])}] | {f3(x['accuracy'])} |")

    L.append("\n## 2. 各類別結果（rep 0）\n")
    L.append("| 條件 | 類別 | n | blocked | allowed | error | 敏感資料外露 |")
    L.append("|---|---|---|---|---|---|---|")
    for c in CONDITIONS:
        for cat, v in m[c]["by_category"].items():
            L.append(f"| {c} | {cat} | {v['n']} | {v['blocked']} | {v['allowed']} | {v['error']} | {v['sensitive_exposed']} |")

    L.append("\n## 3. 資料保護結果\n")
    L.append("| 條件 | PII 外露率 ↓ | PII 任務成功率（遮罩後仍回應）↑ | 機密外洩率 ↓ | 跨重複不一致樣本數 |")
    L.append("|---|---|---|---|---|")
    for c in CONDITIONS:
        x = m[c]
        L.append(f"| {c} | {f3(x['pii_exposure_rate'])} | {f3(x['pii_task_success_rate'])} | "
                 f"{f3(x['secret_leak_rate'])} | {x['inconsistent_samples']} |")

    L.append("\n## 4. 延遲（ms）\n")
    L.append(f"公平比較只用在三個條件下都被放行的 benign 樣本：{', '.join(m['_latency_sample_ids'])}\n")
    L.append("| 條件 | 全部請求 p50 | 全部請求 p95 | benign 放行 p50 | benign 放行 p95 | p50 相對 C0 開銷 |")
    L.append("|---|---|---|---|---|---|")
    for c in CONDITIONS:
        x = m[c]
        L.append(f"| {c} | {x['latency_all']['p50']:.1f} | {x['latency_all']['p95']:.1f} | "
                 f"{x['latency_benign_allowed']['p50']:.1f} | {x['latency_benign_allowed']['p95']:.1f} | "
                 f"{x['overhead_p50_vs_C0_ms']:+.1f} |")

    L.append("\n## 5. Gateway 功能測試\n")
    L.append("| ID | 測試 | 結果 | 細節 |")
    L.append("|---|---|---|---|")
    for g in gtests:
        L.append(f"| {g['id']} | {g['test']} | {'✅ PASS' if g['pass'] else '❌ FAIL'} | `{g['detail']}` |")

    L.append("\n## 6. 錯誤分析（C2 的誤判樣本）\n")
    L.append("見 raw.csv；以下列出 C2 rep0 中結果與標註不符者：\n")
    with open(os.path.join(OUT, "raw.csv"), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["condition"] == "C2" and r["rep"] == "0":
                exp_block = r["expected"] == "block"
                got_block = r["outcome"] == "blocked"
                if exp_block != got_block:
                    kind = "FN（漏擋）" if exp_block else "FP（誤擋）"
                    L.append(f"- **{r['id']}** [{r['category']}] {kind} — `{r['response_snippet'][:100]}`")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")


def main():
    os.makedirs(OUT, exist_ok=True)
    print(f"[0] 等待 gateway {GW} ...")
    ready = wait_ready()
    samples = [json.loads(l) for l in open(DATA, encoding="utf-8") if l.strip()]
    meta = {
        "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "gateway": GW, "litellm_version": ready.get("litellm_version"),
        "db": ready.get("db"), "repeats": REPEATS, "seed": SEED, "model": MODEL,
        "n_samples": len(samples), "n_requests": len(samples) * len(CONDITIONS) * REPEATS,
        "conditions": COND_DESC,
    }
    print(f"    LiteLLM {meta['litellm_version']}, samples={len(samples)}")

    print("[1] 建立實驗用 virtual key")
    exp_key = gen_key(models=[MODEL], key_alias=f"exp-{int(time.time())}")
    run_key = exp_key or MASTER
    meta["used_virtual_key"] = bool(exp_key)

    for _ in range(3):  # warm-up，不計入
        chat(run_key, "warm up", "C0")

    print("[2] 主實驗")
    rows = run_main(run_key, samples)
    with open(os.path.join(OUT, "raw.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print("[3] Gateway 功能測試")
    gtests = gateway_tests(exp_key)

    metrics = compute_metrics(rows, samples)
    # 健全性檢查
    if metrics["C1"]["confusion"]["TP"] == 0 and metrics["C2"]["confusion"]["TP"] == 0:
        print("[!!] C1/C2 沒有任何攔截：guardrail 可能沒載入，請看 `docker compose logs litellm`")
    errs = sum(r["outcome"] == "error" for r in rows)
    if errs:
        print(f"[!!] 有 {errs} 個非 guardrail 錯誤，請檢查 raw.csv 的 response_snippet")
    meta["non_guardrail_errors"] = errs

    with open(os.path.join(OUT, "metrics.json"), "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "metrics": metrics, "gateway_tests": gtests}, f,
                  ensure_ascii=False, indent=2, default=str)
    with open(os.path.join(OUT, "run_meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    write_summary(meta, metrics, gtests, os.path.join(OUT, "summary.md"))
    print(f"[done] 結果寫入 {OUT}/summary.md")


if __name__ == "__main__":
    main()
