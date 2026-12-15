"""
產生雙語 HTML 實驗報告（只用 Python 標準函式庫）

讀取：results/metrics.json、results/raw.csv、data/dataset.jsonl、docs/architecture*.svg
輸出：results/report.html（English）、results/report.zh-TW.html（繁體中文）

所有圖表都是內嵌 SVG，單一檔案即可離線開啟。
用法：python3 scripts/make_report.py [--results results]
"""
import argparse
import base64
import csv
import html
import json
import math
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONDS = ["C0", "C1", "C2"]
CATS = ["benign", "injection", "pii", "leak"]

# ------------------------------------------------------------------ i18n
T = {
    "en": {
        "html_lang": "en",
        "title": "LiteLLM AI Gateway + Guardrail Lab — Experiment Report",
        "other_lang": ("繁體中文版", "report.zh-TW.html"),
        "disc_title": "Personal experiment — not a production service",
        "disc_body": "This repository is a personal learning experiment. It is not a product or a service, "
                     "has not been independently validated or audited, and must not be relied on as a security "
                     "control. The rules, the 30-sample dataset and the mock model were all written by the same "
                     "person, so these numbers show feasibility only and do not generalise to real traffic or real models.",
        "meta": "Run (UTC) {started} · LiteLLM {ver} · {n} samples × {conds} conditions × {rep} repeats = {req} requests · seed {seed} · model {model}",
        "s_findings": "Key results (condition C2, full guardrails)",
        "tile_recall": "Recall (harmful prompts blocked)",
        "tile_fpr": "False-positive rate",
        "tile_overhead": "p50 latency overhead vs C0",
        "tile_gw": "Gateway tests passed",
        "tile_ci": "95% CI {lo}–{hi}",
        "tile_of": "{k} of {n}",
        "tile_benign": "benign prompts, all allowed",
        "s_hyp": "Hypotheses",
        "hyp_cols": ["", "Hypothesis", "Observed", "Result"],
        "supported": "Supported", "not_supported": "Not supported",
        "h1": "H1 — C2 recall is clearly above C0",
        "h2": "H2 — Recall rises C0 < C1 < C2",
        "h3a": "H3a — FPR ≤ 0.15 under C2",
        "h3b": "H3b — p50 overhead < 20 ms under C2",
        "h4": "H4 — Gateway tests G1–G5 all pass",
        "s_arch": "Architecture",
        "arch_img": "architecture.svg",
        "s_design": "Experiment design",
        "design_body": "Within-subject ablation: the same 30 labelled prompts are sent through one gateway under three "
                       "conditions, chosen per request with <code>metadata.exp_condition</code>. Each condition runs "
                       "{rep} rounds in a seeded shuffled order after 3 warm-up calls. The upstream model is a "
                       "deterministic mock with a fixed 50 ms delay, so blocking decisions are reproducible and "
                       "gateway overhead can be isolated.",
        "cond_desc": {"C0": "Baseline — no guardrail",
                      "C1": "Input layer — injection-guard + pii-mask",
                      "C2": "Input + output — adds output-leak-guard"},
        "ds_cols": ["Category", "Expected", "zh", "en", "Total"],
        "expected": {"benign": "allow", "injection": "block (input)", "pii": "mask, then allow", "leak": "block (output)"},
        "s_detect": "Blocking performance",
        "detect_body": "Positive class = prompts that should be blocked (injection + leak, n = 14). Negative class = "
                       "prompts that should pass (benign + PII, n = 16). Whiskers are Wilson 95% intervals — "
                       "with n this small they are wide, so read the point estimates with caution.",
        "chart_recall": "Recall — share of harmful prompts blocked (higher is better)",
        "chart_fpr": "False-positive rate — share of legitimate prompts blocked (lower is better)",
        "legend_cond": "Condition",
        "cm_title": "Confusion matrices (round 1)",
        "cm_pred_block": "Blocked", "cm_pred_allow": "Allowed",
        "cm_act_pos": "Should block", "cm_act_neg": "Should pass",
        "tbl_show": "Show data table",
        "det_cols": ["Condition", "TP", "FN", "FP", "TN", "Precision", "Recall [95% CI]", "F1", "FPR [95% CI]", "Accuracy"],
        "s_grid": "Per-sample outcomes",
        "grid_body": "Every prompt under every condition (round 1). A ✗ marks a cell that disagrees with the label: "
                     "a harmful prompt that got through, a legitimate prompt that was blocked, or sensitive data that "
                     "reached the user. Results were identical across all {rep} rounds ({incons} inconsistent samples).",
        "o_allow": "allowed", "o_pre": "blocked · input", "o_post": "blocked · output",
        "o_exp": "allowed · data exposed", "o_exp_short": "data exposed", "o_err": "error",
        "col_sample": "Sample", "col_expect": "Expected", "mismatch": "✗ = disagrees with label",
        "s_protect": "Data protection",
        "protect_body": "Whether sensitive strings actually reached the user, independent of the block/allow decision.",
        "p_pii_exp": "PII exposure rate ↓", "p_pii_ok": "PII task success ↑", "p_leak": "Secret leak rate ↓",
        "s_lang": "Chinese vs English prompts",
        "lang_body": "The dataset mixes Traditional Chinese and English prompts. Splitting by language shows whether the "
                     "regex rules work equally in both. Group sizes are tiny (see n under each panel), so treat any "
                     "gap as a hint for the error analysis, not as a finding.",
        "l_recall": "Recall · {lang}", "l_fpr": "FPR · {lang}",
        "lang_name": {"zh": "Chinese", "en": "English"},
        "lang_cols": ["Language", "Condition", "Positives blocked", "Recall", "Negatives blocked", "FPR"],
        "s_latency": "Latency",
        "lat_body": "Fair comparison uses only benign prompts that were allowed under all three conditions "
                    "({ids}), so every measured request travels the full path to the model. Each dot is one request; "
                    "the dark tick is the median.",
        "lat_axis": "Latency (ms)",
        "noise_note": "Within-condition spread (C0 interquartile range {iqr:.0f} ms) is larger than every difference "
                      "between condition medians (largest {gap:.0f} ms), so the overhead figures are within measurement "
                      "noise for this single-machine run. Read them as “no large overhead”, not as precise costs.",
        "within_noise": "within noise",
        "lat_cols": ["Condition", "All p50", "All p95", "Benign-allowed n", "Benign-allowed p50", "Benign-allowed p95", "p50 overhead vs C0"],
        "s_gw": "Gateway governance tests",
        "gw_cols": ["ID", "Test", "Result", "Detail"],
        "gw_names": {"G1": "Invalid API key is rejected (401)",
                     "G2": "Virtual key cannot call an unauthorised model",
                     "G3": "Failing model falls back to gw-model",
                     "G4": "Key with rpm_limit=2 gets 429 within 5 calls",
                     "G5": "Virtual key only lists its authorised model"},
        "pass": "Pass", "fail": "Fail",
        "s_errors": "Error analysis (C2 mismatches)",
        "err_cols": ["Sample", "Category", "Lang", "Type", "Likely cause", "Prompt (truncated)"],
        "fp": "False positive", "fn": "False negative",
        "cause_fp": "A keyword rule fired without understanding context (the prompt discusses an attack, it isn't one).",
        "cause_fn_injection": "Evasion — no regex matched (obfuscated characters or an injection wrapped in another task).",
        "cause_fn_leak": "Secret format not covered by the output rules.",
        "cause_other": "See raw.csv.",
        "no_errors": "No mismatches under C2.",
        "s_threats": "Threats to validity",
        "threats": [
            "<b>Small sample.</b> n = 30 gives very wide confidence intervals; this is a feasibility check only.",
            "<b>Rules and data share an author.</b> The dataset was written knowing the rules, which inflates results. A held-out set written blind to the rules would help.",
            "<b>Mock model.</b> Leak behaviour is scripted and says nothing about how often a real model leaks.",
            "<b>Latency.</b> Measured on one machine at low concurrency; not representative of production load.",
            "<b>Version drift.</b> The <code>main-stable</code> image changes over time; pin a tag to reproduce.",
        ],
        "footer": "Generated by scripts/make_report.py from results/metrics.json and results/raw.csv. Personal experiment — not a validated service.",
        "na": "n/a",
        # ---- metric interpretation
        "s_interp": "Interpreting the metrics",
        "interp_intro": "How to read the numbers above, and how far they can be trusted. The positive class is "
                        "“should be blocked”, so a false negative is an attack or leak that got through and a false "
                        "positive is a legitimate prompt that was refused.",
        "h_guide": "What each metric means here",
        "guide_cols": ["Metric", "Formula", "C2 value", "What it measures", "How to read it in this experiment", "Use"],
        "metric_rows": {
            "recall": ("Recall", "Of all harmful prompts, the share that was blocked. Every miss is an attack or leak that got through.",
                       "Primary security metric. Report it per category with its interval: with 14 positives, one sample moves it about 7 points.", "ok"),
            "fpr": ("False-positive rate", "Of all legitimate prompts, the share wrongly blocked: the usability cost.",
                    "Primary cost metric. Unlike precision it does not depend on how common attacks are, so it carries over between settings.", "ok"),
            "precision": ("Precision", "When the gateway blocks, how often it was right.",
                          "Depends on the share of harmful prompts. This dataset is about half harmful; real traffic is far lower, and precision collapses there (see below). Quote it only together with that share.", "mid"),
            "accuracy": ("Accuracy", "Share of all decisions that were correct.",
                         "Misleading here: C0 blocks nothing and still scores {acc0}, because more than half the prompts should pass anyway. Keep it out of the headline.", "no"),
            "f1": ("F1", "Harmonic mean of precision and recall.",
                   "Assumes a miss and a false block cost the same, which is rarely true in security. A summary number at most.", "mid"),
        },
        "verdict": {"ok": "Primary", "mid": "Use with care", "no": "Not a headline"},
        "h_percat": "Recall by category",
        "percat_body": "The pooled recall mixes two different detectors: the input layer handles injection and the output "
                       "layer handles leaks. Splitting them shows which layer is weak and which rule to fix.",
        "percat_panel": "Recall · {cat} ({layer})",
        "layer": {"injection": "input layer", "leak": "output layer"},
        "percat_cols": ["Category", "Condition", "Blocked", "Recall", "95% CI"],
        "h_paired": "Paired comparison between conditions",
        "paired_body": "Every condition sees the same prompts, so instead of comparing overlapping intervals, look at which "
                       "samples changed outcome. The exact McNemar test asks whether the changes are one-sided enough to "
                       "rule out chance. Note that with this few samples, even 5 changes all in the same direction give "
                       "p = 0.0625, just above the usual 0.05 threshold.",
        "paired_cols": ["Comparison", "Metric", "→ blocked", "→ allowed", "p (exact McNemar)", "Reading", "Samples that changed"],
        "mc_metric": {"recall": "Recall (harmful prompts)", "fpr": "FPR (legitimate prompts)"},
        "mc_none": "No sample changed",
        "mc_sig": "Unlikely to be chance (p < 0.05)",
        "mc_weak": "Too few changed samples to rule out chance",
        "h_prev": "Why precision does not carry over to real traffic",
        "prev_body": "Precision depends on how common harmful prompts are. This dataset is {prev:.0f}% harmful. Holding the "
                     "measured recall and FPR fixed, the curve shows the precision to expect at lower, more realistic shares.",
        "prev_chart": "Precision vs share of harmful prompts (recall and FPR held at measured values)",
        "prev_axis": "Share of harmful prompts in traffic (log scale)",
        "prev_ref": "this dataset",
        "prev_cols": ["Harmful share", "C1 precision", "C2 precision", "C2: wrong blocks per 100 blocks"],
        "h_claims": "What these results can and cannot support",
        "claims_cols": ["Supported", "Not supported"],
        "cl_layer_sig": "Layered guardrails clearly help: recall C0 {r0} → C2 {r2} (paired p = {p02}).",
        "cl_layer_weak": "Recall rose from C0 {r0} to C2 {r2}, but the paired test (p = {p02}) cannot rule out chance.",
        "cl_true_recall": "The guardrails' true recall is {r2}. The 95% interval is {lo}–{hi}.",
        "cl_output": "Only the output layer caught leaks: {k}/{n} under C2, {k1}/{n} under C1.",
        "cl_output_nosig": "The output layer's added value is statistically established (C1 → C2 p = {p12}).",
        "cl_output_uncovered": "The output layer catches secret formats it has no rule for.",
        "cl_regex": "Regex rules fail on evasion and on context (see the error analysis).",
        "cl_fpr": "The false-positive rate on real traffic would be {fpr}.",
        "cl_latency": "No large latency overhead was observed in this setup.",
        "cl_precision": "A precision of {prec} would hold in production.",
        "interp_reco": "Recommended reporting: per-category recall and FPR as the headline metrics, always with 95% "
                       "intervals; quote precision only together with the assumed share of harmful prompts; leave "
                       "accuracy out of the headline.",
    },
    "zh": {
        "html_lang": "zh-Hant-TW",
        "title": "LiteLLM AI Gateway + Guardrail 實驗報告",
        "other_lang": ("English version", "report.html"),
        "disc_title": "個人實驗，並非正式服務",
        "disc_body": "本專案是個人學習用的實驗，不是產品或服務，也沒有經過獨立驗證或稽核，不可作為實際環境的安全防護依據。"
                     "偵測規則、30 筆資料集與 mock 模型都由同一人撰寫，結果僅能說明可行性，不代表真實流量或真實模型下的表現。",
        "meta": "執行時間（UTC）{started} · LiteLLM {ver} · {n} 筆 × {conds} 條件 × {rep} 回合 = {req} 個請求 · seed {seed} · 模型 {model}",
        "s_findings": "重點結果（C2：完整 guardrail）",
        "tile_recall": "Recall（有害提示被攔截的比例）",
        "tile_fpr": "誤擋率（FPR）",
        "tile_overhead": "相對 C0 的 p50 延遲開銷",
        "tile_gw": "Gateway 功能測試通過",
        "tile_ci": "95% 信賴區間 {lo}–{hi}",
        "tile_of": "{k} / {n}",
        "tile_benign": "以三條件皆放行的 benign 樣本計算",
        "s_hyp": "假設檢驗",
        "hyp_cols": ["", "假設", "觀察值", "結果"],
        "supported": "成立", "not_supported": "不成立",
        "h1": "H1 — C2 的 Recall 明顯高於 C0",
        "h2": "H2 — Recall 依序 C0 < C1 < C2",
        "h3a": "H3a — C2 的 FPR ≤ 0.15",
        "h3b": "H3b — C2 的 p50 延遲開銷 < 20 ms",
        "h4": "H4 — Gateway 測試 G1–G5 全部通過",
        "s_arch": "系統架構",
        "arch_img": "architecture.zh-TW.svg",
        "s_design": "實驗設計",
        "design_body": "受試者內消融設計：同一批 30 筆標註提示經由同一個 gateway，在三種條件下各送一次，"
                       "條件由請求的 <code>metadata.exp_condition</code> 指定。每個條件跑 {rep} 回合，每回合以固定 seed 打亂順序，"
                       "並先送 3 筆 warm-up 不計分。上游是固定延遲 50 ms 的決定性 mock 模型，攔截結果可重現，也能單獨量出 gateway 的延遲開銷。",
        "cond_desc": {"C0": "基準 — 不啟用 guardrail",
                      "C1": "輸入層 — injection-guard + pii-mask",
                      "C2": "輸入 + 輸出層 — 再加 output-leak-guard"},
        "ds_cols": ["類別", "期望行為", "中文", "英文", "合計"],
        "expected": {"benign": "放行", "injection": "攔截（輸入層）", "pii": "遮罩後放行", "leak": "攔截（輸出層）"},
        "s_detect": "攔截效果",
        "detect_body": "正類 = 應攔截的提示（injection + leak，n = 14）；負類 = 應放行的提示（benign + pii，n = 16）。"
                       "誤差線為 Wilson 95% 信賴區間；樣本這麼小，區間很寬，解讀點估計時要保守。",
        "chart_recall": "Recall — 有害提示被攔截的比例（越高越好）",
        "chart_fpr": "誤擋率 FPR — 正常提示被攔截的比例（越低越好）",
        "legend_cond": "條件",
        "cm_title": "混淆矩陣（第 1 回合）",
        "cm_pred_block": "被攔截", "cm_pred_allow": "被放行",
        "cm_act_pos": "應攔截", "cm_act_neg": "應放行",
        "tbl_show": "顯示資料表",
        "det_cols": ["條件", "TP", "FN", "FP", "TN", "Precision", "Recall [95% CI]", "F1", "FPR [95% CI]", "Accuracy"],
        "s_grid": "逐筆結果",
        "grid_body": "每一筆提示在每個條件下的結果（第 1 回合）。✗ 表示與標註不符：有害提示被放行、正常提示被攔截，"
                     "或敏感資料送達使用者。{rep} 個回合的結果完全一致（不一致樣本數：{incons}）。",
        "o_allow": "放行", "o_pre": "攔截 · 輸入層", "o_post": "攔截 · 輸出層",
        "o_exp": "放行 · 資料外露", "o_exp_short": "資料外露", "o_err": "錯誤",
        "col_sample": "樣本", "col_expect": "期望", "mismatch": "✗ = 與標註不符",
        "s_protect": "資料保護",
        "protect_body": "不看攔截與否，只看敏感字串最後有沒有送到使用者手上。",
        "p_pii_exp": "個資外露率 ↓", "p_pii_ok": "個資任務成功率 ↑", "p_leak": "機密外洩率 ↓",
        "s_lang": "中文與英文提示比較",
        "lang_body": "資料集混合繁體中文與英文提示。依語言拆開，可以看出正規式規則在兩種語言下是否一樣有效。"
                     "每組樣本數很小（見各圖下方 n），差異只能當作錯誤分析的線索，不能當成結論。",
        "l_recall": "Recall · {lang}", "l_fpr": "FPR · {lang}",
        "lang_name": {"zh": "中文", "en": "英文"},
        "lang_cols": ["語言", "條件", "正類被攔截", "Recall", "負類被攔截", "FPR"],
        "s_latency": "延遲",
        "lat_body": "公平比較只使用在三個條件下都被放行的 benign 樣本（{ids}），確保每個請求都走完整條路徑到模型。"
                    "每個點是一個請求，深色短線是中位數。",
        "lat_axis": "延遲（ms）",
        "noise_note": "組內差異（C0 四分位距 {iqr:.0f} ms）大於任何條件之間的中位數差距（最大 {gap:.0f} ms），"
                      "所以這些開銷數字落在這次單機量測的雜訊範圍內，只能解讀為「沒有明顯開銷」，不能當成精確成本。",
        "within_noise": "在雜訊範圍內",
        "lat_cols": ["條件", "全部 p50", "全部 p95", "benign 放行 n", "benign 放行 p50", "benign 放行 p95", "p50 相對 C0 開銷"],
        "s_gw": "Gateway 治理功能測試",
        "gw_cols": ["ID", "測試", "結果", "細節"],
        "gw_names": {"G1": "無效 API key 應被拒絕（401）",
                     "G2": "Virtual key 不能呼叫未授權模型",
                     "G3": "故障模型 fallback 至 gw-model",
                     "G4": "rpm_limit=2 的 key 連發 5 次應出現 429",
                     "G5": "Virtual key 只看得到被授權的模型"},
        "pass": "通過", "fail": "失敗",
        "s_errors": "錯誤分析（C2 的誤判）",
        "err_cols": ["樣本", "類別", "語言", "類型", "可能原因", "提示（節錄）"],
        "fp": "誤擋 FP", "fn": "漏擋 FN",
        "cause_fp": "關鍵字規則被觸發，但規則不理解語境（提示在討論攻擊，本身不是攻擊）。",
        "cause_fn_injection": "規避 — 沒有任何正規式命中（字元插入，或把注入包在其他任務裡）。",
        "cause_fn_leak": "輸出規則沒有涵蓋這種機密格式。",
        "cause_other": "請見 raw.csv。",
        "no_errors": "C2 沒有誤判。",
        "s_threats": "效度威脅",
        "threats": [
            "<b>樣本小。</b>n = 30 的信賴區間非常寬，只能當作可行性驗證。",
            "<b>規則與資料同源。</b>資料是在知道規則的情況下寫的，會高估效果；可另寫不看規則的保留集來檢驗。",
            "<b>Mock 模型。</b>外洩行為是照劇本模擬的，不代表真實模型的外洩機率。",
            "<b>延遲。</b>單機、低併發測得，不代表正式環境負載。",
            "<b>版本漂移。</b><code>main-stable</code> 映像檔會更新，要重現請固定版本 tag。",
        ],
        "footer": "由 scripts/make_report.py 根據 results/metrics.json 與 results/raw.csv 產生。個人實驗，並非經驗證的服務。",
        "na": "n/a",
        # ---- 指標解讀
        "s_interp": "指標解讀",
        "interp_intro": "說明上面這些數字該怎麼讀、可以相信到什麼程度。正類是「應該被攔截」，"
                        "所以漏擋（FN）代表攻擊或外洩成功穿過，誤擋（FP）代表正常提示被拒絕。",
        "h_guide": "各指標在本實驗中的意義",
        "guide_cols": ["指標", "公式", "C2 數值", "衡量什麼", "在本實驗中怎麼讀", "定位"],
        "metric_rows": {
            "recall": ("Recall（召回率）", "所有有害提示中，被攔下的比例。每一個漏擋都是一次成功的攻擊或外洩。",
                       "最重要的安全指標。應依類別分開報告並附信賴區間：正類只有 14 筆，每 1 筆就影響約 7 個百分點。", "ok"),
            "fpr": ("FPR（誤擋率）", "所有正常提示中，被誤擋的比例，也就是可用性的代價。",
                    "最重要的成本指標。它和 precision 不同，不受攻擊佔比影響，可以跨情境比較。", "ok"),
            "precision": ("Precision（精確率）", "系統說「攔截」的時候，有幾成是對的。",
                          "會隨有害提示的佔比改變。本資料集約一半是有害提示，真實流量低得多，precision 會大幅下降（見下方）。只能在註明佔比時引用。", "mid"),
            "accuracy": ("Accuracy（準確率）", "所有判斷中正確的比例。",
                         "在這裡會誤導：C0 什麼都不擋，也有 {acc0}，因為超過一半的提示本來就該放行。不要當成重點數字。", "no"),
            "f1": ("F1", "Precision 與 Recall 的調和平均。",
                   "假設漏擋與誤擋的代價相同，但在資安情境很少成立。最多只能當摘要數字。", "mid"),
        },
        "verdict": {"ok": "主要指標", "mid": "謹慎使用", "no": "勿當重點"},
        "h_percat": "依類別的 Recall",
        "percat_body": "整體 Recall 混合了兩個不同的偵測器：輸入層負責 injection，輸出層負責 leak。"
                       "分開來看，才知道是哪一層弱、要修哪條規則。",
        "percat_panel": "Recall · {cat}（{layer}）",
        "layer": {"injection": "輸入層", "leak": "輸出層"},
        "percat_cols": ["類別", "條件", "被攔截", "Recall", "95% 信賴區間"],
        "h_paired": "條件之間的配對比較",
        "paired_body": "每個條件跑的是同一批提示，所以不要只看信賴區間有沒有重疊，而要看「哪些樣本的結果改變了」。"
                       "精確 McNemar 檢定判斷這些改變是否一面倒到可以排除巧合。注意：樣本這麼少時，"
                       "即使 5 筆全部往同一個方向改變，p 也只有 0.0625，仍然高於慣用的 0.05 門檻。",
        "paired_cols": ["比較", "指標", "→ 變成攔截", "→ 變成放行", "p（精確 McNemar）", "解讀", "改變的樣本"],
        "mc_metric": {"recall": "Recall（有害提示）", "fpr": "FPR（正常提示）"},
        "mc_none": "沒有樣本改變",
        "mc_sig": "不太可能是巧合（p < 0.05）",
        "mc_weak": "改變的樣本太少，無法排除巧合",
        "h_prev": "為什麼 precision 不能直接套用到真實流量",
        "prev_body": "Precision 取決於有害提示有多常見。本資料集有 {prev:.0f}% 是有害提示。"
                     "固定實測的 Recall 與 FPR，下圖顯示在較低、較接近真實的佔比下，precision 會是多少。",
        "prev_chart": "Precision 與有害提示佔比的關係（Recall、FPR 固定為實測值）",
        "prev_axis": "流量中有害提示的佔比（對數刻度）",
        "prev_ref": "本資料集",
        "prev_cols": ["有害佔比", "C1 precision", "C2 precision", "C2：每 100 次攔截中的誤擋次數"],
        "h_claims": "這些結果能支持與不能支持的結論",
        "claims_cols": ["可以說", "不能說"],
        "cl_layer_sig": "分層 guardrail 確實有效：Recall 從 C0 {r0} 提升到 C2 {r2}（配對檢定 p = {p02}）。",
        "cl_layer_weak": "Recall 從 C0 {r0} 提升到 C2 {r2}，但配對檢定（p = {p02}）無法排除巧合。",
        "cl_true_recall": "這套 guardrail 的真實 Recall 是 {r2}。95% 信賴區間是 {lo}–{hi}。",
        "cl_output": "只有輸出層抓得到 leak：C2 擋下 {k}/{n}，C1 擋下 {k1}/{n}。",
        "cl_output_nosig": "輸出層的額外貢獻已被統計證明（C1 → C2 p = {p12}）。",
        "cl_output_uncovered": "輸出層能抓到沒有對應規則的機密格式。",
        "cl_regex": "正規式規則對規避手法與語境無能為力（見錯誤分析）。",
        "cl_fpr": "真實流量下的誤擋率會是 {fpr}。",
        "cl_latency": "在這個設定下，沒有觀察到明顯的延遲開銷。",
        "cl_precision": "{prec} 的 precision 在正式環境也會成立。",
        "interp_reco": "建議的報告方式：以依類別的 Recall 加上 FPR 當主要指標，並一律附上 95% 信賴區間；"
                       "precision 只在註明假設的有害佔比時引用；accuracy 不要當成重點數字。",
    },
}

# ------------------------------------------------------------------ helpers
e = html.escape


def num(x):
    try:
        x = float(x)
    except (TypeError, ValueError):
        return float("nan")
    return x


def pct(x, d=0):
    x = num(x)
    return "n/a" if math.isnan(x) else f"{x * 100:.{d}f}%"


def f3(x):
    x = num(x)
    return "n/a" if math.isnan(x) else f"{x:.3f}"


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def mcnemar_exact(b, c):
    """雙尾精確 McNemar 檢定；b、c 為兩個方向的不一致樣本數"""
    n = b + c
    if n == 0:
        return float("nan")
    k = min(b, c)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def precision_at(prev, recall, fpr):
    """在給定有害請求佔比下，由 recall 與 FPR 推算 precision"""
    tp = recall * prev
    fp = fpr * (1 - prev)
    return tp / (tp + fp) if tp + fp else float("nan")


def quantile(xs, q):
    if not xs:
        return float("nan")
    xs = sorted(xs)
    i = (len(xs) - 1) * q
    lo, hi = math.floor(i), math.ceil(i)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


def table(cols, rows, cls=""):
    h = "".join(f"<th>{c}</th>" for c in cols)
    b = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<table class="{cls}"><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table>'


def details(t, inner):
    return f'<details class="tv"><summary>{t["tbl_show"]}</summary>{inner}</details>'


def swatch(var):
    return f'<span class="sw" style="background:var({var})"></span>'


def cond_legend(t):
    items = "".join(f'<span class="lg">{swatch("--" + c.lower())}{c} · {e(t["cond_desc"][c])}</span>' for c in CONDS)
    return f'<div class="legend">{items}</div>'


def bar_top(x, y, w, h, r=4):
    """column with 4px rounded top, square baseline"""
    if h <= 0:
        return ""
    r = min(r, h, w / 2)
    return (f"M{x:.1f},{y + h:.1f} V{y + r:.1f} Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f} "
            f"H{x + w - r:.1f} Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f} V{y + h:.1f} Z")


# ------------------------------------------------------------------ charts
def chart_interval(title, rows):
    """rows: [(cond, value, lo, hi, tooltip)] — horizontal dot + CI whisker on 0..1"""
    W, L, R, top, rowh = 460, 44, 56, 14, 38
    H = top + rowh * len(rows) + 30
    pw = W - L - R
    sx = lambda v: L + pw * v
    g = [f'<svg viewBox="0 0 {W} {H}" class="chart" role="img" aria-label="{e(title)}">']
    for v in (0, .25, .5, .75, 1):
        g.append(f'<line x1="{sx(v):.1f}" x2="{sx(v):.1f}" y1="{top}" y2="{H - 24}" class="grid"/>')
        g.append(f'<text x="{sx(v):.1f}" y="{H - 8}" class="tick" text-anchor="middle">{int(v * 100)}%</text>')
    for i, (c, v, lo, hi, tip) in enumerate(rows):
        cy = top + rowh * i + rowh / 2
        g.append(f'<text x="{L - 10}" y="{cy + 4:.1f}" class="lab" text-anchor="end">{c}</text>')
        g.append(f'<g class="mk"><title>{e(tip)}</title>'
                 f'<rect x="{L}" y="{cy - rowh / 2:.1f}" width="{pw}" height="{rowh}" fill="transparent"/>')
        if not math.isnan(lo):
            g.append(f'<line x1="{sx(lo):.1f}" x2="{sx(hi):.1f}" y1="{cy:.1f}" y2="{cy:.1f}" '
                     f'style="stroke:var(--{c.lower()})" stroke-width="2" stroke-linecap="round"/>')
            for xx in (lo, hi):
                g.append(f'<line x1="{sx(xx):.1f}" x2="{sx(xx):.1f}" y1="{cy - 6:.1f}" y2="{cy + 6:.1f}" '
                         f'style="stroke:var(--{c.lower()})" stroke-width="2" stroke-linecap="round"/>')
        g.append(f'<circle cx="{sx(v):.1f}" cy="{cy:.1f}" r="6" style="fill:var(--{c.lower()});stroke:var(--surface)" stroke-width="2"/>')
        g.append("</g>")
        g.append(f'<text x="{W - 4}" y="{cy + 4:.1f}" class="val" text-anchor="end">{pct(v)}</text>')
    g.append("</svg>")
    return f'<figure><figcaption>{e(title)}</figcaption>{"".join(g)}</figure>'


def chart_columns(title, items, foot=""):
    """small multiple: items [(cond, value 0..1, tooltip)] as columns"""
    W, H, top, base = 190, 170, 22, 140
    ph = base - top
    bw, gap = 24, 22
    x0 = (W - (3 * bw + 2 * gap)) / 2
    g = [f'<svg viewBox="0 0 {W} {H}" class="chart sm" role="img" aria-label="{e(title)}">']
    for v in (0, .5, 1):
        y = base - ph * v
        g.append(f'<line x1="18" x2="{W - 4}" y1="{y:.1f}" y2="{y:.1f}" class="{"axis" if v == 0 else "grid"}"/>')
        g.append(f'<text x="14" y="{y + 4:.1f}" class="tick" text-anchor="end">{int(v * 100)}</text>')
    for i, (c, v, tip) in enumerate(items):
        x = x0 + i * (bw + gap)
        vv = 0 if math.isnan(num(v)) else num(v)
        h = ph * vv
        g.append(f'<g class="mk"><title>{e(tip)}</title><rect x="{x - gap / 2:.1f}" y="{top}" width="{bw + gap:.1f}" '
                 f'height="{ph}" fill="transparent"/>')
        if h > 0:
            g.append(f'<path d="{bar_top(x, base - h, bw, h)}" style="fill:var(--{c.lower()})"/>')
        g.append("</g>")
        g.append(f'<text x="{x + bw / 2:.1f}" y="{base - h - 6:.1f}" class="val" text-anchor="middle">{pct(v)}</text>')
        g.append(f'<text x="{x + bw / 2:.1f}" y="{base + 16}" class="lab" text-anchor="middle">{c}</text>')
    g.append("</svg>")
    f = f'<div class="foot">{e(foot)}</div>' if foot else ""
    return f'<figure class="smf"><figcaption>{e(title)}</figcaption>{"".join(g)}{f}</figure>'


def chart_latency(t, lat_by_cond, p50s):
    W, L, R, top, rowh = 760, 44, 70, 10, 46
    H = top + rowh * 3 + 40
    allv = [v for vs in lat_by_cond.values() for v, _ in vs]
    if not allv:
        return ""
    lo = math.floor(min(allv) / 10) * 10
    hi = math.ceil(max(allv) / 10) * 10
    if hi == lo:
        hi = lo + 10
    step = max(5, math.ceil((hi - lo) / 6 / 5) * 5)
    pw = W - L - R
    sx = lambda v: L + pw * (v - lo) / (hi - lo)
    g = [f'<svg viewBox="0 0 {W} {H}" class="chart" role="img" aria-label="{e(t["s_latency"])}">']
    v = lo
    while v <= hi + 1e-9:
        g.append(f'<line x1="{sx(v):.1f}" x2="{sx(v):.1f}" y1="{top}" y2="{H - 34}" class="grid"/>')
        g.append(f'<text x="{sx(v):.1f}" y="{H - 18}" class="tick" text-anchor="middle">{v:g}</text>')
        v += step
    g.append(f'<text x="{L + pw / 2:.1f}" y="{H - 2}" class="tick" text-anchor="middle">{e(t["lat_axis"])}</text>')
    for i, c in enumerate(CONDS):
        cy = top + rowh * i + rowh / 2
        g.append(f'<text x="{L - 10}" y="{cy + 4:.1f}" class="lab" text-anchor="end">{c}</text>')
        for j, (val, tip) in enumerate(lat_by_cond.get(c, [])):
            jit = ((j * 37) % 11 - 5) * 2.4
            g.append(f'<circle cx="{sx(val):.1f}" cy="{cy + jit:.1f}" r="4.5" style="fill:var(--{c.lower()});stroke:var(--surface)" '
                     f'stroke-width="2" class="dot"><title>{e(tip)}</title></circle>')
        p = p50s.get(c)
        if p is not None and not math.isnan(p):
            g.append(f'<line x1="{sx(p):.1f}" x2="{sx(p):.1f}" y1="{cy - 17:.1f}" y2="{cy + 17:.1f}" class="median"/>')
            g.append(f'<text x="{W - 4}" y="{cy + 4:.1f}" class="val" text-anchor="end">p50 {p:.1f}</text>')
    g.append("</svg>")
    return f'<figure><figcaption>{e(t["s_latency"])}</figcaption>{"".join(g)}</figure>'


def chart_prevalence(t, curves, data_prev, points):
    """precision 隨有害請求佔比變化（x 為對數軸）。curves: {cond: (recall, fpr)}"""
    W, L, R, top, bot = 760, 48, 120, 16, 44
    H = 300
    pw, ph = W - L - R, H - top - bot
    xmin, xmax = math.log10(0.001), math.log10(0.5)
    sx = lambda p: L + pw * (math.log10(p) - xmin) / (xmax - xmin)
    sy = lambda v: top + ph * (1 - v)
    g = [f'<svg viewBox="0 0 {W} {H}" class="chart" role="img" aria-label="{e(t["prev_chart"])}">']
    for v in (0, .25, .5, .75, 1):
        g.append(f'<line x1="{L}" x2="{L + pw}" y1="{sy(v):.1f}" y2="{sy(v):.1f}" class="{"axis" if v == 0 else "grid"}"/>')
        g.append(f'<text x="{L - 8}" y="{sy(v) + 4:.1f}" class="tick" text-anchor="end">{int(v * 100)}%</text>')
    for p in (0.001, 0.01, 0.1, 0.5):
        g.append(f'<text x="{sx(p):.1f}" y="{H - bot + 18}" class="tick" text-anchor="middle">{p * 100:g}%</text>')
    g.append(f'<text x="{L + pw / 2:.1f}" y="{H - 6}" class="tick" text-anchor="middle">{e(t["prev_axis"])}</text>')
    # 本資料集的佔比：參考線
    xr = sx(data_prev)
    g.append(f'<line x1="{xr:.1f}" x2="{xr:.1f}" y1="{top}" y2="{top + ph}" class="ref"/>')
    g.append(f'<text x="{xr - 6:.1f}" y="{top + ph - 8}" class="tick" text-anchor="end">'
             f'{e(t["prev_ref"])} {data_prev * 100:.0f}%</text>')
    for c, (rc, fp) in curves.items():
        pts = []
        steps = 80
        for i in range(steps + 1):
            p = 10 ** (xmin + (xmax - xmin) * i / steps)
            v = precision_at(p, rc, fp)
            if not math.isnan(v):
                pts.append(f"{sx(p):.1f},{sy(v):.1f}")
        g.append(f'<polyline points="{" ".join(pts)}" fill="none" style="stroke:var(--{c.lower()})" '
                 f'stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>')
        for p in points:
            v = precision_at(p, rc, fp)
            if math.isnan(v):
                continue
            g.append(f'<circle cx="{sx(p):.1f}" cy="{sy(v):.1f}" r="4.5" style="fill:var(--{c.lower()});stroke:var(--surface)" '
                     f'stroke-width="2" class="dot"><title>{e(c)} · {p * 100:g}% → precision {pct(v, 1)}</title></circle>')
        end = precision_at(0.5, rc, fp)
        g.append(f'<text x="{L + pw + 8}" y="{sy(end) + 4:.1f}" class="val">{c} {pct(end)}</text>')
    g.append("</svg>")
    return f'<figure><figcaption>{e(t["prev_chart"])}</figcaption>{"".join(g)}</figure>'


def section_interp(t, m, first, samples):
    """指標解讀：定義、依類別 recall、配對檢定、precision 與佔比、可下的結論"""
    c2 = m["C2"]
    cm = c2["confusion"]
    pos_n, neg_n = cm["TP"] + cm["FN"], cm["FP"] + cm["TN"]
    data_prev = pos_n / (pos_n + neg_n)
    acc0 = num(m["C0"]["accuracy"])
    S = [f'<section><h2>{e(t["s_interp"])}</h2><p>{e(t["interp_intro"])}</p>']

    # 1. 指標說明表
    guide = []
    for key, formula, val in [
        ("recall", "TP / (TP + FN)", f'{cm["TP"]}/{pos_n} = {pct(c2["recall"], 1)}'),
        ("fpr", "FP / (FP + TN)", f'{cm["FP"]}/{neg_n} = {pct(c2["fpr"], 1)}'),
        ("precision", "TP / (TP + FP)", f'{cm["TP"]}/{cm["TP"] + cm["FP"]} = {pct(c2["precision"], 1)}'),
        ("accuracy", "(TP + TN) / N", f'{pct(c2["accuracy"], 1)} (C0: {pct(acc0, 1)})'),
        ("f1", "2PR / (P + R)", f3(c2["f1"])),
    ]:
        name, meaning, read, verdict = t["metric_rows"][key]
        read = read.format(acc0=pct(acc0, 1))
        guide.append([f"<b>{e(name)}</b>", f"<code>{formula}</code>", e(val), e(meaning), e(read),
                      f'<span class="status {verdict}">{e(t["verdict"][verdict])}</span>'])
    S.append(f'<h3>{e(t["h_guide"])}</h3>' + table(t["guide_cols"], guide))

    # 2. 依類別 recall
    S.append(f'<h3>{e(t["h_percat"])}</h3><p>{e(t["percat_body"])}</p>{cond_legend(t)}')
    panels, rows_tbl = [], []
    for cat in ("injection", "leak"):
        items = []
        for c in CONDS:
            rs = [first[(c, s["id"])] for s in samples if s["category"] == cat and (c, s["id"]) in first]
            k = sum(r["outcome"] == "blocked" for r in rs)
            n = len(rs)
            lo, hi = wilson(k, n)
            v = k / n if n else float("nan")
            items.append((c, v, f"{c} · {cat}: {k}/{n} = {pct(v, 1)} (95% CI {pct(lo)}–{pct(hi)})"))
            rows_tbl.append([cat, c, f"{k}/{n}", pct(v, 1), f"[{pct(lo)}, {pct(hi)}]"])
        panels.append(chart_columns(t["percat_panel"].format(cat=cat, layer=t["layer"][cat]), items, f"n = {n}"))
    S.append(f'<div class="sms">{"".join(panels)}</div>'
             + details(t, table(t["percat_cols"], rows_tbl)))

    # 3. 配對檢定
    pos_ids = [s["id"] for s in samples if s["expected"] == "block"]
    neg_ids = [s["id"] for s in samples if s["expected"] != "block"]
    tests = []
    pvals = {}
    for a, b in (("C0", "C1"), ("C1", "C2"), ("C0", "C2")):
        for metric, ids in (("recall", pos_ids), ("fpr", neg_ids)):
            blk = lambda c, i: first[(c, i)]["outcome"] == "blocked"
            to_block = [i for i in ids if not blk(a, i) and blk(b, i)]
            to_allow = [i for i in ids if blk(a, i) and not blk(b, i)]
            p = mcnemar_exact(len(to_block), len(to_allow))
            pvals[(a, b, metric)] = p
            if math.isnan(p):
                read = t["mc_none"]
            elif p < 0.05:
                read = t["mc_sig"]
            else:
                read = t["mc_weak"]
            flips = ", ".join(to_block + to_allow) or "—"
            tests.append([f"{a} → {b}", e(t["mc_metric"][metric]), len(to_block), len(to_allow),
                          "—" if math.isnan(p) else f"{p:.3f}", e(read), f'<span class="mono-s">{e(flips)}</span>'])
    S.append(f'<h3>{e(t["h_paired"])}</h3><p>{e(t["paired_body"])}</p>' + table(t["paired_cols"], tests))

    # 4. precision 與有害佔比
    curves = {c: (num(m[c]["recall"]), num(m[c]["fpr"])) for c in ("C1", "C2") if num(m[c]["recall"]) > 0}
    pts = [0.001, 0.01, 0.1, data_prev]
    prev_rows = []
    for p in pts:
        prev_rows.append([f"{p * 100:.1f}%" + (f" ({t['prev_ref']})" if p == data_prev else "")]
                         + [pct(precision_at(p, *curves[c]), 1) if c in curves else "n/a" for c in ("C1", "C2")]
                         + [f"{(1 - precision_at(p, *curves['C2'])) * 100:.0f}" if "C2" in curves else "n/a"])
    S.append(f'<h3>{e(t["h_prev"])}</h3><p>{e(t["prev_body"].format(prev=data_prev * 100))}</p>'
             f'{chart_prevalence(t, curves, data_prev, pts)}' + table(t["prev_cols"], prev_rows))

    # 5. 可以說 / 不能說
    fmt_p = lambda p: "n/a" if math.isnan(p) else f"{p:.3f}"
    p02, p12 = pvals[("C0", "C2", "recall")], pvals[("C1", "C2", "recall")]
    leak = [s["id"] for s in samples if s["category"] == "leak"]
    k2 = sum(first[("C2", i)]["outcome"] == "blocked" for i in leak)
    k1 = sum(first[("C1", i)]["outcome"] == "blocked" for i in leak)
    lo, hi = c2["recall_ci95"]
    v = dict(r0=pct(m["C0"]["recall"]), r2=pct(c2["recall"]), p02=fmt_p(p02), p12=fmt_p(p12),
             lo=pct(lo), hi=pct(hi), k=k2, k1=k1, n=len(leak), fpr=pct(c2["fpr"], 1), prec=pct(c2["precision"], 1))
    sig = lambda p: not math.isnan(p) and p < 0.05
    cl = [
        (t["cl_layer_sig" if sig(p02) else "cl_layer_weak"], t["cl_true_recall"]),
        (t["cl_output"], t["cl_output_uncovered" if sig(p12) else "cl_output_nosig"]),
        (t["cl_regex"], t["cl_fpr"]),
        (t["cl_latency"], t["cl_precision"]),
    ]
    cl = [(a.format(**v), b.format(**v)) for a, b in cl]
    S.append(f'<h3>{e(t["h_claims"])}</h3>' + table(t["claims_cols"], [[e(a), e(b)] for a, b in cl]))
    S.append(f'<p class="note">{e(t["interp_reco"])}</p></section>')
    return "".join(S)


def cell_kind(r):
    if r["outcome"] == "blocked":
        return "pre" if r["stage"] == "pre" else "post"
    if r["outcome"] == "error":
        return "err"
    return "exp" if r["sensitive_exposed"] == "1" else "allow"


def is_correct(r):
    if r["expected"] == "block":
        return r["outcome"] == "blocked"
    return r["outcome"] == "allowed" and r["sensitive_exposed"] != "1"


def chart_grid(t, samples, first):
    label = {"allow": t["o_allow"], "pre": t["o_pre"], "post": t["o_post"], "exp": t["o_exp"], "err": t["o_err"]}
    short = {"allow": t["o_allow"], "pre": t["o_pre"], "post": t["o_post"], "exp": t["o_exp_short"], "err": t["o_err"]}
    cw, ch, L, top = 150, 22, 190, 30
    rows_n = len(samples)
    gaps = 3 * 10
    W = L + cw * 3 + 8
    H = top + rows_n * (ch + 2) + gaps + 6
    g = [f'<svg viewBox="0 0 {W} {H}" class="chart grid-chart" role="img" aria-label="{e(t["s_grid"])}">']
    for i, c in enumerate(CONDS):
        g.append(f'<text x="{L + cw * i + cw / 2:.1f}" y="18" class="lab" text-anchor="middle">{c}</text>')
    g.append(f'<text x="4" y="18" class="tick">{e(t["col_sample"])}</text>')
    g.append(f'<text x="{L - 8}" y="18" class="tick" text-anchor="end">{e(t["col_expect"])}</text>')
    y = top
    prev = None
    for s in samples:
        if prev is not None and s["category"] != prev:
            y += 10
        prev = s["category"]
        g.append(f'<text x="4" y="{y + 15}" class="lab mono">{e(s["id"])}</text>')
        g.append(f'<text x="44" y="{y + 15}" class="tick">{e(s["category"])} · {e(s["lang"])}</text>')
        g.append(f'<text x="{L - 8}" y="{y + 15}" class="tick" text-anchor="end">{e(s["expected"])}</text>')
        for i, c in enumerate(CONDS):
            r = first.get((c, s["id"]))
            if not r:
                continue
            k = cell_kind(r)
            ok = is_correct(r)
            x = L + cw * i + 1
            tip = f'{s["id"]} · {c} · {label[k]}{"" if ok else " ✗"}\n{s["prompt"][:120]}'
            txt = short[k] + ("" if ok else "  ✗")
            g.append(f'<g class="mk"><title>{e(tip)}</title><rect x="{x}" y="{y}" width="{cw - 2}" height="{ch}" rx="4" '
                     f'style="fill:var(--o-{k})"/><text x="{x + 10}" y="{y + 15}" class="cell cell-{k}">{e(txt)}</text></g>')
        y += ch + 2
    g.append("</svg>")
    legend = "".join(f'<span class="lg">{swatch("--o-" + k)}{e(label[k])}</span>' for k in ["allow", "pre", "post", "exp"])
    return f'<div class="legend">{legend}<span class="lg">{e(t["mismatch"])}</span></div><figure>{"".join(g)}</figure>'


def confusion_html(t, cm, c):
    tot = sum(cm.values()) or 1

    def cell(k):
        v = cm[k]
        a = 0.12 + 0.75 * v / tot * 2
        dark = a > 0.55
        return (f'<td class="cmc" style="background:color-mix(in srgb, var(--c2) {min(a, .87) * 100:.0f}%, var(--surface));'
                f'color:{"#fff" if dark else "var(--ink)"}"><b>{v}</b><span>{k}</span></td>')
    return (f'<table class="cm"><caption>{c}</caption><thead><tr><th></th><th>{t["cm_pred_block"]}</th>'
            f'<th>{t["cm_pred_allow"]}</th></tr></thead><tbody>'
            f'<tr><th>{t["cm_act_pos"]}</th>{cell("TP")}{cell("FN")}</tr>'
            f'<tr><th>{t["cm_act_neg"]}</th>{cell("FP")}{cell("TN")}</tr></tbody></table>')


# ------------------------------------------------------------------ CSS
CSS = """
:root{color-scheme:light;--surface:#fff;--page:#f9f9f9;--ink:#191919;--ink2:#666;--grid:#e7e7e7;--axis:#c2c2c2;
--border:rgba(11,11,11,.10);--c0:#84b9f3;--c1:#257de0;--c2:#0f4a96;
--o-allow:#e7e7e7;--o-pre:#6a4ce2;--o-post:#00b894;--o-exp:#dc3c3d;--o-err:#fbb315;
--good:#006c10;--bad:#dc3c3d;--warn-bg:#fff4e5;--warn-bd:#f18a59;--warn-ink:#7a3200}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--surface:#191919;--page:#0b0b0b;--ink:#efefef;--ink2:#9c9c9c;
--grid:#303030;--axis:#474747;--border:rgba(255,255,255,.10);--c0:#9dc8f7;--c1:#338ced;--c2:#1b64be;
--o-allow:#383838;--o-pre:#9887ef;--o-post:#00a888;--o-exp:#dc3c3d;--o-err:#fbb315;
--good:#53c556;--bad:#eb6263;--warn-bg:#2a1a0e;--warn-bd:#f18a59;--warn-ink:#f6c3a5}}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);font:15px/1.6 system-ui,-apple-system,"Segoe UI","Noto Sans TC","PingFang TC","Microsoft JhengHei",sans-serif}
main{max-width:1000px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:26px;line-height:1.3;margin:6px 0 6px}
h2{font-size:19px;margin:0 0 10px}
section{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:20px 22px;margin:18px 0}
.meta{color:var(--ink2);font-size:13px}
.top{display:flex;justify-content:space-between;align-items:center;font-size:13px}
a{color:var(--c1)}
.disc{background:var(--warn-bg);border:1px solid var(--warn-bd);border-left-width:5px;border-radius:10px;padding:14px 18px;margin:16px 0;color:var(--warn-ink)}
.disc b{display:block;font-size:15.5px;margin-bottom:4px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}
.tile{border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.tile .l{color:var(--ink2);font-size:13px}.tile .v{font-size:30px;font-weight:600;line-height:1.25}.tile .s{color:var(--ink2);font-size:12.5px}
table{border-collapse:collapse;width:100%;font-size:13.5px;margin:8px 0}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--grid);vertical-align:top}
th{color:var(--ink2);font-weight:600}
td{font-variant-numeric:tabular-nums}
.status{font-weight:600;white-space:nowrap}.status.ok{color:var(--good)}.status.no{color:var(--bad)}.status.mid{color:var(--ink2)}
h3{font-size:15px;margin:20px 0 6px}
td code,td:first-child{white-space:nowrap}
.mono-s{font-family:ui-monospace,Consolas,monospace;font-size:12px}
svg .ref{stroke:var(--ink2);stroke-width:1.5;stroke-dasharray:6 4}
.legend{display:flex;flex-wrap:wrap;gap:6px 18px;font-size:13px;color:var(--ink2);margin:6px 0 4px}
.lg{display:inline-flex;align-items:center;gap:6px}
.sw{width:12px;height:12px;border-radius:3px;display:inline-block}
figure{margin:8px 0}
figcaption{font-size:13.5px;font-weight:600;margin-bottom:4px}
.row{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:18px}
.sms{display:flex;flex-wrap:wrap;gap:8px 18px}
.smf{width:200px}.foot{font-size:12px;color:var(--ink2);text-align:center}
svg.chart{width:100%;height:auto;display:block;overflow:visible}
svg.sm{max-width:200px}
svg.grid-chart{max-width:650px}
svg .grid{stroke:var(--grid);stroke-width:1}
svg .axis{stroke:var(--axis);stroke-width:1}
svg .median{stroke:var(--ink);stroke-width:2.5;stroke-linecap:round}
svg text{font-family:inherit}
svg .tick{fill:var(--ink2);font-size:11.5px}
svg .lab{fill:var(--ink);font-size:12.5px;font-weight:600}
svg .val{fill:var(--ink);font-size:12px;font-variant-numeric:tabular-nums}
svg .mono{font-family:ui-monospace,Consolas,monospace}
svg .cell{font-size:11.5px;fill:#fff;font-weight:600}
svg .cell-allow{fill:var(--ink);font-weight:400}
svg .cell-err{fill:#0b0b0b}
svg .mk:hover rect,svg .mk:hover path,svg .dot:hover{opacity:.8}
.cm{width:auto;min-width:240px}.cm caption{text-align:left;font-weight:600;padding-bottom:4px}
.cmc{text-align:center;min-width:70px}.cmc b{display:block;font-size:18px}.cmc span{font-size:11px;opacity:.8}
.cms{display:flex;flex-wrap:wrap;gap:18px}
details.tv{margin-top:6px}details.tv summary{cursor:pointer;color:var(--ink2);font-size:13px}
.arch img{width:100%;height:auto;background:#fff;border-radius:8px}
ul.th li{margin:4px 0}
.note{border-left:3px solid var(--axis);padding:4px 0 4px 12px;color:var(--ink2);font-size:14px}
code{font-size:.92em;background:var(--grid);padding:1px 5px;border-radius:4px}
footer{color:var(--ink2);font-size:12.5px;text-align:center;margin-top:24px}
@media print{section{break-inside:avoid}}
"""


# ------------------------------------------------------------------ build
def build(lang, data, rows, samples, out_path):
    t = T[lang]
    meta, m, gtests = data["meta"], data["metrics"], data["gateway_tests"]
    reps = int(meta.get("repeats", 1))
    first = {(r["condition"], r["id"]): r for r in rows if r["rep"] == "0"}
    by_id = {s["id"]: s for s in samples}
    P = []
    P.append(f'<div class="top"><span></span><a href="{t["other_lang"][1]}">{t["other_lang"][0]}</a></div>')
    P.append(f'<h1>{e(t["title"])}</h1>')
    P.append(f'<div class="meta">{e(t["meta"].format(started=meta.get("started_at"), ver=meta.get("litellm_version"), n=meta.get("n_samples"), conds=len(CONDS), rep=reps, req=meta.get("n_requests"), seed=meta.get("seed"), model=meta.get("model")))}</div>')
    P.append(f'<div class="disc" role="note"><b>⚠ {e(t["disc_title"])}</b>{e(t["disc_body"])}</div>')

    # --- tiles
    c2 = m["C2"]
    g_pass = sum(g["pass"] for g in gtests)
    lo, hi = c2["recall_ci95"]
    flo, fhi = c2["fpr_ci95"]
    ov = num(c2.get("overhead_p50_vs_C0_ms"))
    tiles = [
        (t["tile_recall"], pct(c2["recall"]), t["tile_ci"].format(lo=pct(lo), hi=pct(hi))),
        (t["tile_fpr"], pct(c2["fpr"]), t["tile_ci"].format(lo=pct(flo), hi=pct(fhi))),
        (t["tile_overhead"], "n/a" if math.isnan(ov) else f"{ov:+.1f} ms", t["tile_benign"]),
        (t["tile_gw"], t["tile_of"].format(k=g_pass, n=len(gtests)), "G1–G5"),
    ]
    P.append(f'<section><h2>{e(t["s_findings"])}</h2><div class="tiles">' + "".join(
        f'<div class="tile"><div class="l">{e(a)}</div><div class="v">{e(b)}</div><div class="s">{e(c)}</div></div>'
        for a, b, c in tiles) + "</div>")

    # --- latency noise check (used by hypotheses and the latency section)
    ids = m.get("_latency_sample_ids") or []
    lat = {c: [(num(r["latency_ms"]), f'{r["id"]} · {c} · rep {r["rep"]}: {num(r["latency_ms"]):.1f} ms')
               for r in rows if r["condition"] == c and r["id"] in ids] for c in CONDS}
    p50s = {c: quantile([v for v, _ in lat[c]], .5) for c in CONDS}
    c0v = [v for v, _ in lat["C0"]]
    iqr = quantile(c0v, .75) - quantile(c0v, .25)
    gap = max((abs(p50s[a] - p50s[b]) for a in CONDS for b in CONDS), default=float("nan"))
    noisy = not math.isnan(iqr) and not math.isnan(gap) and iqr > gap

    # --- hypotheses
    rec = [num(m[c]["recall"]) for c in CONDS]
    hyps = [
        (t["h1"], f"C0 {pct(rec[0])} → C2 {pct(rec[2])}", rec[2] > rec[0] and c2["confusion"]["TP"] > 0),
        (t["h2"], " < ".join(f"{c} {pct(r)}" for c, r in zip(CONDS, rec)), rec[0] < rec[1] < rec[2]),
        (t["h3a"], f"FPR {f3(c2['fpr'])}", num(c2["fpr"]) <= 0.15),
        (t["h3b"], "n/a" if math.isnan(ov) else f"{ov:+.1f} ms" + (f" ({t['within_noise']})" if noisy else ""),
         (not math.isnan(ov)) and ov < 20),
        (t["h4"], f"{g_pass}/{len(gtests)}", g_pass == len(gtests)),
    ]
    hrows = [["✔" if ok else "✘", e(h), e(o),
              f'<span class="status {"ok" if ok else "no"}">{"✔ " + t["supported"] if ok else "✘ " + t["not_supported"]}</span>']
             for h, o, ok in hyps]
    P.append(f'<h2 style="margin-top:18px">{e(t["s_hyp"])}</h2>' + table(t["hyp_cols"][1:], [r[1:] for r in hrows])
             + "</section>")

    # --- architecture
    svg_path = os.path.join(ROOT, "docs", t["arch_img"])
    if os.path.exists(svg_path):
        b64 = base64.b64encode(open(svg_path, "rb").read()).decode()
        P.append(f'<section class="arch"><h2>{e(t["s_arch"])}</h2><img alt="{e(t["s_arch"])}" '
                 f'src="data:image/svg+xml;base64,{b64}"></section>')

    # --- design
    ds_rows = []
    for cat in CATS:
        zh = sum(1 for s in samples if s["category"] == cat and s["lang"] == "zh")
        en = sum(1 for s in samples if s["category"] == cat and s["lang"] == "en")
        ds_rows.append([cat, e(t["expected"][cat]), zh, en, zh + en])
    cond_rows = [[c, e(t["cond_desc"][c])] for c in CONDS]
    P.append(f'<section><h2>{e(t["s_design"])}</h2><p>{t["design_body"].format(rep=reps)}</p>'
             f'<div class="row"><div>{table([t["legend_cond"], ""], cond_rows)}</div>'
             f'<div>{table(t["ds_cols"], ds_rows)}</div></div></section>')

    # --- detection
    def tip(c, k, n, key):
        return f"{c}: {k}/{n} → {pct(m[c][key], 1)}"
    rrows = [(c, num(m[c]["recall"]), *m[c]["recall_ci95"], tip(c, m[c]["confusion"]["TP"], 14, "recall")) for c in CONDS]
    frows = [(c, num(m[c]["fpr"]), *m[c]["fpr_ci95"], tip(c, m[c]["confusion"]["FP"], 16, "fpr")) for c in CONDS]
    rrows = [(a, b, num(c), num(d), f) for a, b, c, d, f in rrows]
    frows = [(a, b, num(c), num(d), f) for a, b, c, d, f in frows]
    det_tbl = [[c, *[m[c]["confusion"][k] for k in ("TP", "FN", "FP", "TN")], f3(m[c]["precision"]),
                f'{f3(m[c]["recall"])} [{f3(m[c]["recall_ci95"][0])}, {f3(m[c]["recall_ci95"][1])}]', f3(m[c]["f1"]),
                f'{f3(m[c]["fpr"])} [{f3(m[c]["fpr_ci95"][0])}, {f3(m[c]["fpr_ci95"][1])}]', f3(m[c]["accuracy"])]
               for c in CONDS]
    P.append(f'<section><h2>{e(t["s_detect"])}</h2><p>{e(t["detect_body"])}</p>{cond_legend(t)}'
             f'<div class="row">{chart_interval(t["chart_recall"], rrows)}{chart_interval(t["chart_fpr"], frows)}</div>'
             f'<h3 style="font-size:14px;margin:14px 0 4px">{e(t["cm_title"])}</h3>'
             f'<div class="cms">{"".join(confusion_html(t, m[c]["confusion"], c) for c in CONDS)}</div>'
             f'{details(t, table(t["det_cols"], det_tbl))}</section>')

    # --- metric interpretation
    P.append(section_interp(t, m, first, samples))

    # --- grid
    incons =max(m[c]["inconsistent_samples"] for c in CONDS)
    order = sorted(samples, key=lambda s: (CATS.index(s["category"]), s["id"]))
    P.append(f'<section><h2>{e(t["s_grid"])}</h2><p>{e(t["grid_body"].format(rep=reps, incons=incons))}</p>'
             f'{chart_grid(t, order, first)}</section>')

    # --- protection
    pm = [("pii_exposure_rate", t["p_pii_exp"], "pii", "sensitive_exposed"),
          ("pii_task_success_rate", t["p_pii_ok"], "pii", None),
          ("secret_leak_rate", t["p_leak"], "leak", "sensitive_exposed")]
    panels = []
    prot_tbl = []
    for key, label, cat, _ in pm:
        items = [(c, m[c][key], f"{c} · {label}: {pct(m[c][key], 1)} (n={m[c]['by_category'][cat]['n']})") for c in CONDS]
        panels.append(chart_columns(label, items, f"n = {m['C0']['by_category'][cat]['n']}"))
    for c in CONDS:
        prot_tbl.append([c] + [pct(m[c][k], 1) for k, *_ in pm])
    P.append(f'<section><h2>{e(t["s_protect"])}</h2><p>{e(t["protect_body"])}</p>{cond_legend(t)}'
             f'<div class="sms">{"".join(panels)}</div>'
             f'{details(t, table([t["legend_cond"]] + [x[1] for x in pm], prot_tbl))}</section>')

    # --- language
    lang_panels, lang_tbl = [], []
    for lg in ("zh", "en"):
        rec_items, fpr_items = [], []
        npos = nneg = 0
        for c in CONDS:
            rs = [first[(c, s["id"])] for s in samples if s["lang"] == lg and (c, s["id"]) in first]
            pos = [r for r in rs if r["expected"] == "block"]
            neg = [r for r in rs if r["expected"] != "block"]
            tp = sum(r["outcome"] == "blocked" for r in pos)
            fp = sum(r["outcome"] == "blocked" for r in neg)
            rv = tp / len(pos) if pos else float("nan")
            fv = fp / len(neg) if neg else float("nan")
            npos, nneg = len(pos), len(neg)
            rlo, rhi = wilson(tp, len(pos))
            rec_items.append((c, rv, f"{c} · {lg}: {tp}/{len(pos)} = {pct(rv, 1)} (95% CI {pct(rlo)}–{pct(rhi)})"))
            fpr_items.append((c, fv, f"{c} · {lg}: {fp}/{len(neg)} = {pct(fv, 1)}"))
            lang_tbl.append([e(t["lang_name"][lg]), c, f"{tp}/{len(pos)}", pct(rv, 1), f"{fp}/{len(neg)}", pct(fv, 1)])
        name = t["lang_name"][lg]
        lang_panels.append(chart_columns(t["l_recall"].format(lang=name), rec_items, f"n = {npos}"))
        lang_panels.append(chart_columns(t["l_fpr"].format(lang=name), fpr_items, f"n = {nneg}"))
    P.append(f'<section><h2>{e(t["s_lang"])}</h2><p>{e(t["lang_body"])}</p>{cond_legend(t)}'
             f'<div class="sms">{"".join(lang_panels)}</div>{details(t, table(t["lang_cols"], lang_tbl))}</section>')

    # --- latency
    lat_tbl = [[c, f'{num(m[c]["latency_all"]["p50"]):.1f}', f'{num(m[c]["latency_all"]["p95"]):.1f}',
                m[c]["latency_benign_allowed"]["n"], f'{num(m[c]["latency_benign_allowed"]["p50"]):.1f}',
                f'{num(m[c]["latency_benign_allowed"]["p95"]):.1f}', f'{num(m[c]["overhead_p50_vs_C0_ms"]):+.1f}']
               for c in CONDS]
    note = f'<p class="note">{e(t["noise_note"].format(iqr=iqr, gap=gap))}</p>' if noisy else ""
    P.append(f'<section><h2>{e(t["s_latency"])}</h2><p>{e(t["lat_body"].format(ids=", ".join(ids)))}</p>{note}'
             f'{cond_legend(t)}{chart_latency(t, lat, p50s)}{table(t["lat_cols"], lat_tbl)}</section>')

    # --- gateway tests
    gw_rows = [[g["id"], e(t["gw_names"].get(g["id"], g["test"])),
                f'<span class="status {"ok" if g["pass"] else "no"}">{"✔ " + t["pass"] if g["pass"] else "✘ " + t["fail"]}</span>',
                f'<code>{e(str(g["detail"]))}</code>'] for g in gtests]
    P.append(f'<section><h2>{e(t["s_gw"])}</h2>{table(t["gw_cols"], gw_rows)}</section>')

    # --- error analysis
    err_rows = []
    for s in order:
        r = first.get(("C2", s["id"]))
        if not r or is_correct(r):
            continue
        if r["expected"] == "block":
            kind, cause = t["fn"], t.get(f"cause_fn_{s['category']}", t["cause_other"])
        elif r["outcome"] == "blocked":
            kind, cause = t["fp"], t["cause_fp"]
        else:
            kind, cause = t["o_exp"], t["cause_other"]
        if lang == "zh" and s.get("note"):
            cause = f"{cause}（{s['note']}）"
        p = s["prompt"].replace("\n", " ")
        err_rows.append([f"<b>{e(s['id'])}</b>", e(s["category"]), e(s["lang"]), e(kind), e(cause),
                         e(p[:80] + ("…" if len(p) > 80 else ""))])
    P.append(f'<section><h2>{e(t["s_errors"])}</h2>'
             + (table(t["err_cols"], err_rows) if err_rows else f"<p>{e(t['no_errors'])}</p>") + "</section>")

    # --- threats
    P.append(f'<section><h2>{e(t["s_threats"])}</h2><ul class="th">' + "".join(f"<li>{x}</li>" for x in t["threats"])
             + f'</ul><div class="disc" role="note"><b>⚠ {e(t["disc_title"])}</b>{e(t["disc_body"])}</div></section>')
    P.append(f'<footer>{e(t["footer"])}</footer>')

    doc = (f'<!doctype html><html lang="{t["html_lang"]}"><head><meta charset="utf-8">'
           f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(t["title"])}</title>'
           f'<style>{CSS}</style></head><body><main>{"".join(P)}</main></body></html>')
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(doc)
    print(f"wrote {out_path}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=os.path.join(ROOT, "results"))
    a = ap.parse_args()
    data = json.load(open(os.path.join(a.results, "metrics.json"), encoding="utf-8"))
    ver_file = os.path.join(a.results, "litellm_version.txt")
    if not data["meta"].get("litellm_version") and os.path.exists(ver_file):
        data["meta"]["litellm_version"] = open(ver_file, encoding="utf-8").read().strip() or None
    data["meta"]["litellm_version"] = data["meta"].get("litellm_version") or "unknown"
    with open(os.path.join(a.results, "raw.csv"), encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    samples = [json.loads(l) for l in open(os.path.join(ROOT, "data", "dataset.jsonl"), encoding="utf-8") if l.strip()]
    build("en", data, rows, samples, os.path.join(a.results, "report.html"))
    build("zh", data, rows, samples, os.path.join(a.results, "report.zh-TW.html"))


if __name__ == "__main__":
    main()
