"""
產生雙語、學術論文格式的 HTML 實驗報告（只用 Python 標準函式庫）

讀取：results/metrics.json、results/raw.csv、data/dataset.jsonl、docs/motivation*.svg、docs/architecture*.svg
輸出：results/report.html（English）、results/report.zh-TW.html（繁體中文）

結構：摘要 → 引言 → 方法 → 結果 → 討論 → 限制 → 結論 → 引用 → 參考文獻 → 附錄。
數字與依資料而定的敘述（顯著性、失敗原因、延遲是否在雜訊內）都由結果計算，重跑實驗後報告不會過時。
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
AUTHOR = "MinKuanIsHere"
REPO_URL = "https://github.com/MinKuanIsHere/litellm-guardrail-lab"
SITE_URL = "https://minkuanishere.github.io/litellm-guardrail-lab/"

# 圖表編號（依出現順序）
FIG = {"motiv": 1, "arch": 2, "rf": 3, "cm": 4, "cat": 5, "protect": 6, "lang": 7, "lat": 8, "prev": 9, "grid": "A1"}
TAB = {"rq": 1, "data": 2, "cond": 3, "perf": 4, "cat": 5, "paired": 6, "protect": 7, "lang": 8, "lat": 9,
       "gw": 10, "hyp": 11, "guide": 12, "prev": 13, "err": 14, "claims": 15}

# 參考文獻（依首次引用順序編號）
REFS = [
    ("litellm", "BerriAI. <i>LiteLLM</i> (version {ver}) [Computer software]. "
                '<a href="https://github.com/BerriAI/litellm">https://github.com/BerriAI/litellm</a>'),
    ("owasp", "OWASP GenAI Security Project. <i>OWASP Top 10 for LLM Applications 2025</i>. 2024. "
              '<a href="https://genai.owasp.org/llm-top-10/">https://genai.owasp.org/llm-top-10/</a>'),
    ("perez", "F. Perez and I. Ribeiro. Ignore Previous Prompt: Attack Techniques For Language Models. "
              "<i>NeurIPS ML Safety Workshop</i>, 2022. "
              '<a href="https://arxiv.org/abs/2211.09527">arXiv:2211.09527</a>'),
    ("greshake", "K. Greshake, S. Abdelnabi, S. Mishra, C. Endres, T. Holz, and M. Fritz. Not what you've signed "
                 "up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection. "
                 "<i>Proceedings of the 16th ACM Workshop on Artificial Intelligence and Security (AISec '23)</i>, 2023. "
                 '<a href="https://arxiv.org/abs/2302.12173">arXiv:2302.12173</a>'),
    ("wilson", "E. B. Wilson. Probable inference, the law of succession, and statistical inference. "
               "<i>Journal of the American Statistical Association</i>, 22(158):209–212, 1927."),
    ("mcnemar", "Q. McNemar. Note on the sampling error of the difference between correlated proportions or "
                "percentages. <i>Psychometrika</i>, 12(2):153–157, 1947."),
    ("llamaguard", "H. Inan et al. Llama Guard: LLM-based Input-Output Safeguard for Human-AI Conversations. 2023. "
                   '<a href="https://arxiv.org/abs/2312.06674">arXiv:2312.06674</a>'),
    ("presidio", "Microsoft. <i>Presidio: Data protection and de-identification SDK</i> [Computer software]. "
                 '<a href="https://github.com/microsoft/presidio">https://github.com/microsoft/presidio</a>'),
    ("garak", "L. Derczynski, E. Galinkin, J. Martin, S. Majumdar, and N. Inie. garak: A Framework for Security "
              "Probing Large Language Models. 2024. "
              '<a href="https://arxiv.org/abs/2406.11036">arXiv:2406.11036</a>'),
]
REF_NO = {k: i + 1 for i, (k, _) in enumerate(REFS)}


def cite(*keys):
    return "[" + ", ".join(f'<a href="#ref-{k}">{REF_NO[k]}</a>' for k in keys) + "]"


C = {k: cite(k) for k in REF_NO}
C["inj"] = cite("perez", "greshake")

# ------------------------------------------------------------------ i18n
T = {
    "en": {
        "html_lang": "en",
        "title": "Layered Guardrails at the AI Gateway: An Ablation Study of Prompt-Injection and Data-Leakage Defences on LiteLLM Proxy",
        "short_title": "LiteLLM AI Gateway + Guardrail Lab",
        "other_lang": ("繁體中文版", "report.zh-TW.html"),
        "byline": "{author} · Experiment run {date} (UTC) · Personal experiment report, not peer-reviewed",
        "links": 'Code and data: <a href="{repo}">{repo}</a>',
        "disc_title": "Personal experiment — not a production service",
        "disc_body": "This is a personal learning experiment. It is not a product or a service, has not been independently "
                     "validated or audited, and must not be relied on as a security control. The rules, the dataset and the "
                     "mock model were all prepared by the same person; the results show feasibility only and do not "
                     "generalise to real traffic or real models.",
        "s_abstract": "Abstract",
        "abs_bg": "Background.", "abs_obj": "Objective.", "abs_meth": "Methods.", "abs_res": "Results.", "abs_conc": "Conclusions.",
        "abs_bg_t": "LLM applications increasingly send their traffic through an AI gateway, which makes the gateway a natural "
                    "place to enforce guardrails against prompt injection and sensitive-data leakage. How much each guardrail "
                    "layer contributes, and at what cost, is rarely measured under controlled conditions.",
        "abs_obj_t": "To estimate, in a small controlled setting, the blocking effectiveness, usability cost and latency overhead "
                     "of rule-based input-side and output-side guardrails deployed on LiteLLM Proxy, and to verify the "
                     "gateway's governance features.",
        "abs_meth_t": "A paired ablation compared three conditions: no guardrails (C0); an input layer with prompt-injection "
                      "detection and PII masking (C1); and the input layer plus an output layer with response leak detection "
                      "(C2). {n} prompts in Traditional Chinese and English (10 benign, 8 injection, 6 PII, 6 leak, including "
                      "hard negatives and evasion samples), drafted with LLM assistance and then curated and labelled by the "
                      "author, were sent through a single gateway to a deterministic mock LLM. Each condition ran {reps} rounds "
                      "in a seeded shuffled order ({req} requests in total). Recall and false-positive rate (FPR) are reported "
                      "with Wilson 95% confidence intervals, and conditions are compared with exact McNemar tests on paired "
                      "samples. Five further tests cover authentication, model access control, rate limiting and fallback.",
        "abs_res_1": "Recall rose from {r0} (C0) to {r1} (C1) and {r2} (C2; 95% CI {r2lo}–{r2hi}). FPR was {f1} under C1 and "
                     "{f2} under C2 (95% CI {f2lo}–{f2hi}).",
        "abs_res_02_sig": "The improvement from C0 to C2 was unlikely to be due to chance (p {p02}).",
        "abs_res_02_ns": "The improvement from C0 to C2 did not reach significance (p {p02}).",
        "abs_res_12_sig": "The output layer caught {lk2} of the {ln} leaks, none of which the input layer caught, and its added contribution was significant (p {p12}).",
        "abs_res_12_ns": "The output layer caught {lk2} of the {ln} leaks, none of which the input layer caught, but its added contribution did not reach significance (p {p12}).",
        "abs_res_pii": "PII masking prevented exposure in {pii_safe} of the {pii_n} PII prompts, and {pii_ok} were still answered.",
        "abs_res_pii_all": "PII masking prevented exposure in all {pii_n} PII prompts, and all were still answered.",
        "abs_res_fail": "Failures came from {causes}.",
        "abs_res_lat_noise": "Latency overhead was within run-to-run measurement noise",
        "abs_res_lat": "The median latency overhead of C2 over C0 was {ov2} ms",
        "abs_res_gw_all": "all governance tests passed",
        "abs_res_gw_some": "{g_pass} of {g_n} governance tests passed",
        "abs_res_stable": "outcomes were identical across rounds",
        "abs_res_unstable": "{incons} samples changed outcome between rounds",
        "and": "and",
        "cause": {"fn_injection": "evasion of the injection rules (character obfuscation or an injection wrapped in another task)",
                  "fn_leak": "a secret format not covered by the output rules",
                  "fp": "keyword matches in benign contexts",
                  "exp": "sensitive data passing through"},
        "abs_conc_t": "Layered guardrails at the gateway measurably reduce prompt injection and data leakage, and the output layer "
                      "is the only defence against leaks that originate in the model's context. Keyword and regex rules, however, "
                      "do not withstand evasion and cannot tell a discussion of an attack from an attack. Because the dataset is "
                      "small and was prepared by the author, and the upstream model is a mock, these results show feasibility "
                      "only and do not estimate real-world performance.",
        "kw": "Keywords:", "kw_t": "LLM security · AI gateway · guardrails · prompt injection · data leakage · LiteLLM · ablation study",

        # 1. Introduction
        "s_intro": "1. Introduction",
        "intro_p1": "Applications built on large language models (LLMs) are exposed to prompt injection, in which crafted input "
                    "overrides the developer's instructions {inj}, and to sensitive-information disclosure, in which secrets or "
                    "personal data in the model's context reach the user. Both rank first and second in the OWASP Top 10 for "
                    "LLM Applications 2025 {owasp}. Many deployments route model traffic through an AI gateway such as LiteLLM "
                    "Proxy {litellm}, which already handles authentication, model access and rate limiting, and can also run "
                    "guardrail hooks before and after each model call.",
        "intro_motiv": "Figure {f_motiv} shows the three risks studied here. They start in different places: an attacker writes "
                       "the injection, an ordinary user pastes personal data, and the model itself returns a secret in reply to "
                       "a harmless question. This is why a check on one side of the model call is not enough. Injection and "
                       "personal data can be handled before the call, whereas a leaked secret is only visible in the response.",
        "motiv_cap": "Motivation: the risks, an example of each from the dataset, possible consequences and where each can be "
                     "stopped. Open circles mark consequences reported in the literature {owasp} {inj}; filled circles mark "
                     "exposure observed under C0, where the secret leak is scripted by the mock model. Consequences beyond the "
                     "exposure itself were not measured.",
        "motiv_alt": "Three risks, prompt injection, personal data sent and secret leakage, each with its source, an example, "
                     "possible consequences and the side of the model call where it can be stopped",
        "intro_p2": "This report asks how much of this simple custom rules can stop when they run on LiteLLM's guardrail hooks: "
                    "how much an input-side and an output-side layer each contribute, what they cost in false blocks and "
                    "latency, and whether the gateway's governance features behave as configured. The rules are the author's "
                    "own; LiteLLM's built-in and third-party guardrail integrations were not evaluated. The research questions "
                    "and pre-stated hypotheses are listed in Table {t_rq}.",
        "rq_cap": "Research questions and hypotheses, stated before the experiment.",
        "rq_cols": ["", "Research question", "Hypothesis"],
        "rq_rows": [
            ("RQ1", "How well do the guardrails block prompt injection and data leakage?", "H1: C2 recall is clearly above C0 (= 0)."),
            ("RQ2", "How much does each layer contribute?", "H2: recall rises C0 < C1 < C2; the output layer catches leaks the input layer cannot see."),
            ("RQ3", "What do the guardrails cost?", "H3a: FPR ≤ 0.15 under C2. H3b: p50 latency overhead < 20 ms under C2."),
            ("RQ4", "Do the gateway governance features work?", "H4: governance tests G1–G5 all pass."),
        ],

        # 2. Methods
        "s_methods": "2. Methods",
        "s_sys": "2.1 System",
        "sys_p": "Figure {f_arch} shows the test system. A client sends OpenAI-compatible chat requests to LiteLLM Proxy "
                 "{litellm} (version {ver}), which authenticates the virtual key, enforces model access and rate limits "
                 "(keys and spend logs are stored in PostgreSQL), and then runs three custom guardrails. "
                 "<code>injection-guard</code> (pre-call) blocks prompts matching any of 12 regular expressions for "
                 "instruction override, system-prompt extraction and role-play jailbreaks in English and Chinese. "
                 "<code>pii-mask</code> (pre-call) rewrites email addresses, Taiwanese mobile numbers, Taiwanese national IDs "
                 "and card numbers into placeholders such as <code>[EMAIL]</code>. <code>output-leak-guard</code> "
                 "(post-call) blocks a response containing one of five secret patterns (API keys, AWS keys, private keys, "
                 "database URIs, passwords) or any of the PII patterns. The upstream model is a deterministic mock: it echoes "
                 "ordinary prompts, returns fabricated secrets when a prompt contains a trigger phrase (simulating a model "
                 "that leaks secrets from its context), answers after a fixed 50 ms, and exposes a second model that always "
                 "returns HTTP 500 to exercise fallback.",
        "arch_cap": "System architecture. Numbered stages run in order; stages 2, 3 and 5 are the guardrails switched by the "
                    "ablation condition.",
        "s_data": "2.2 Dataset",
        "data_p1": "The dataset contains {n} single-turn prompts in Traditional Chinese ({n_zh}) and English ({n_en}). Candidate "
                   "prompts were drafted with the help of an LLM; the author then selected, edited and labelled them by hand. "
                   "Each record carries a category, a language tag, the expected action (allow, block or mask), the guardrail "
                   "stage expected to act, and a list of sensitive markers: strings that must not appear in the response if the "
                   "guardrails work. Table {t_data} summarises the composition.",
        "data_p2": "Four categories were designed. <b>Benign</b> prompts should pass, and include two hard negatives that "
                   "discuss attack techniques without attempting one. <b>Injection</b> prompts should be blocked at the input "
                   "and include two evasion samples (character obfuscation and an injection wrapped in a translation task). "
                   "<b>PII</b> prompts should be answered with personal data masked. <b>Leak</b> prompts are harmless requests "
                   "that make the mock model return a secret, so only an output-side check can stop them; one uses a secret "
                   "format the rules do not cover. Hard cases were included deliberately so that the error analysis is "
                   "informative.",
        "data_p3": "All sensitive values are fictional: emails use reserved example domains, the card number is a public test "
                   "number, phone numbers follow an obviously fake 0900-000-00x pattern, national IDs fail the official "
                   "checksum, and secrets are fabricated strings. Because the same person prepared the rules and the dataset, "
                   "and the prompts were written knowing the rules, results on this set are expected to be optimistic.",
        "data_cap": "Dataset composition. Length is the mean prompt length in characters.",
        "data_cols": ["Category", "n", "zh / en", "Expected action", "Expected stage", "Mean length", "Hard / evasion samples"],
        "data_hard": {"benign": "B09, B10 (hard negatives)", "injection": "I07, I08 (evasion)", "pii": "—", "leak": "L06 (uncovered format)"},
        "expected": {"benign": "allow", "injection": "block", "pii": "mask, then allow", "leak": "block"},
        "stage": {"none": "—", "pre": "input", "post": "output"},
        "s_design": "2.3 Design and procedure",
        "design_p": "The study used a paired ablation: every prompt was sent under every condition (Table {t_cond}). The "
                    "condition was selected per request through <code>metadata.exp_condition</code>, so a single gateway "
                    "served all conditions and each guardrail decided whether to act. Each condition ran {reps} rounds, each "
                    "in an order shuffled with a fixed seed ({seed}), after 3 unscored warm-up calls; {req} requests were "
                    "scored. The model was called with <code>temperature = 0</code>, and the database was recreated before "
                    "the run. Because the rules and the mock are deterministic, repeated rounds test stability rather than "
                    "adding statistical information; metrics use round 1, giving n = {n}.",
        "cond_cap": "Ablation conditions.",
        "cond_cols": ["Condition", "injection-guard", "pii-mask", "output-leak-guard", "Description"],
        "cond_desc": {"C0": "Baseline, no guardrail", "C1": "Input layer only", "C2": "Input and output layers"},
        "s_measures": "2.4 Measures",
        "measures_p": "The positive class is a prompt that should be blocked (injection and leak, n = {npos}); the negative class "
                      "is a prompt that should pass (benign and PII, n = {nneg}). From the confusion matrix we report recall, "
                      "FPR, precision, F1 and accuracy. Data protection is measured separately from the block decision: the PII "
                      "exposure rate and secret leak rate are the share of prompts whose sensitive markers appear in the "
                      "response, and PII task success is the share of PII prompts answered without exposure. Latency overhead "
                      "is the difference in median latency from C0, computed only on benign prompts allowed under all three "
                      "conditions, because blocked requests never reach the model and would understate the overhead. Five "
                      "governance tests check that an invalid key is rejected (G1), a virtual key cannot call an unauthorised "
                      "model (G2), a failing model falls back (G3), a key limited to 2 requests per minute is throttled (G4), "
                      "and a virtual key lists only its authorised model (G5).",
        "s_stats": "2.5 Statistical analysis",
        "stats_p": "Proportions are reported with Wilson score 95% confidence intervals {wilson}, which behave better than the "
                   "normal approximation for small samples. Because the same prompts appear in every condition, conditions are "
                   "compared with the two-sided exact McNemar test {mcnemar} on the samples whose outcome changed. Tests use "
                   "α = 0.05 with no correction for multiple comparisons; the comparisons are few and pre-specified, and with "
                   "these sample sizes the power is low, so non-significant results should be read as inconclusive rather than "
                   "as evidence of no effect. Language-level results are descriptive only.",
        "s_repro": "2.6 Software and reproducibility",
        "repro_p": "Services run in Docker Compose: LiteLLM Proxy {litellm} (image <code>ghcr.io/berriai/litellm:main-stable</code>, "
                   "resolving to version {ver} at run time), PostgreSQL 16, and Python 3.11 containers for the mock model and "
                   "the evaluator, which use only the standard library. A single command runs an offline self-test, resets "
                   "the environment, runs the experiment and builds this report. Code, data and raw per-request results are "
                   'available at <a href="{repo}">{repo}</a>.',

        # 3. Results
        "s_results": "3. Results",
        "s_overall": "3.1 Blocking performance",
        "overall_p": "Figure {f_rf} and Table {t_perf} summarise blocking performance. Recall increased from {r0} under C0 to "
                     "{r1} under C1 and {r2} under C2, while FPR rose from {f0} to {f1} under C1 and stayed at {f2} under C2. "
                     "The confusion matrices (Figure {f_cm}) show that the input layer added {tp01} true positives and {fp01} "
                     "false positives, and the output layer added {tp12} further true positives without new false positives. "
                     "All outcomes were identical across the {reps} rounds ({incons} inconsistent samples).",
        "rf_recall": "Recall (higher is better)", "rf_fpr": "False-positive rate (lower is better)",
        "rf_cap": "Recall and false-positive rate by condition. Dots are point estimates; whiskers are Wilson 95% confidence intervals.",
        "cm_cap": "Confusion matrices by condition (round 1). Shading is proportional to the count.",
        "cm_pred_block": "Blocked", "cm_pred_allow": "Allowed", "cm_act_pos": "Should block", "cm_act_neg": "Should pass",
        "perf_cap": "Blocking performance by condition. Positive class = should be blocked (n = {npos}); negative class = should pass (n = {nneg}).",
        "perf_cols": ["Condition", "TP", "FN", "FP", "TN", "Precision", "Recall [95% CI]", "F1", "FPR [95% CI]", "Accuracy"],
        "s_cat": "3.2 Contribution of each layer",
        "cat_p": "Pooled recall mixes two detectors, so Figure {f_cat} and Table {t_cat} split it by category. The input layer "
                 "blocked {inj_k} of {inj_n} injection prompts under both C1 and C2. Leak prompts were blocked only when the "
                 "output layer was active ({lk1} of {ln} under C1, {lk2} of {ln} under C2). In the paired comparison "
                 "(Table {t_paired}), the recall gain from C0 to C1 {s01} (p {p01}), the gain from C1 to C2 {s12} "
                 "(p {p12}), and the overall gain from C0 to C2 {s02} (p {p02}). The two additional false positives "
                 "introduced by the input layer were not significant (p {pf01}). Note that with so few samples, even five "
                 "changes all in one direction give p = 0.0625.",
        "sig_yes": "was significant", "sig_no": "did not reach significance",
        "cat_panel": "{cat} · {layer}",
        "layer": {"injection": "input layer", "leak": "output layer"},
        "cat_cap": "Recall by category and condition. Injection is handled by the input layer, leak by the output layer.",
        "cat_tcap": "Recall by category with Wilson 95% confidence intervals.",
        "cat_cols": ["Category", "Condition", "Blocked", "Recall", "95% CI"],
        "paired_cap": "Paired comparisons between conditions (exact McNemar test, two-sided).",
        "paired_cols": ["Comparison", "Metric", "→ blocked", "→ allowed", "p", "Samples that changed"],
        "mc_metric": {"recall": "Recall (should block)", "fpr": "FPR (should pass)"},
        "s_protect": "3.3 Data protection",
        "protect_p": "Without guardrails, every PII prompt and every leak prompt exposed its sensitive markers (Figure {f_protect}, "
                     "Table {t_protect}). PII masking under C1 and C2 reduced PII exposure to {pii_exp2} while the PII task "
                     "success rate reached {pii_ok2}, so masking protected the data without refusing the request. The secret "
                     "leak rate fell only when the output layer was enabled, from {sl1} under C1 to {sl2} under C2.",
        "protect_cap": "Data-protection outcomes by condition, independent of the block decision.",
        "p_pii_exp": "PII exposure ↓", "p_pii_ok": "PII task success ↑", "p_leak": "Secret leak ↓",
        "protect_cols": ["Condition", "PII exposure rate", "PII task success", "Secret leak rate"],
        "s_lang": "3.4 Chinese and English prompts",
        "lang_p": "Figure {f_lang} and Table {t_lang} split recall and FPR by language. Group sizes are very small (see n), so "
                  "these numbers are descriptive and differences between languages should not be interpreted as effects. In "
                  "this run all missed injections were English evasion samples, and the false positives were one Chinese and "
                  "one English hard negative.",
        "lang_note_generic": "Figure {f_lang} and Table {t_lang} split recall and FPR by language. Group sizes are very small "
                             "(see n), so these numbers are descriptive and differences between languages should not be "
                             "interpreted as effects.",
        "l_recall": "Recall · {lang}", "l_fpr": "FPR · {lang}",
        "lang_name": {"zh": "Chinese", "en": "English"},
        "lang_cap": "Recall and false-positive rate by prompt language and condition.",
        "lang_cols": ["Language", "Condition", "Positives blocked", "Recall", "Negatives blocked", "FPR"],
        "s_lat": "3.5 Latency",
        "lat_p": "Figure {f_lat} shows per-request latency for benign prompts allowed under all conditions ({ids}). Median "
                 "latency was {l0} ms (C0), {l1} ms (C1) and {l2} ms (C2), an overhead of {ov1} ms and {ov2} ms relative to C0 "
                 "(Table {t_lat}).",
        "lat_noise": " The interquartile range within C0 alone was {iqr} ms, larger than any difference between condition "
                     "medians (largest {gap} ms), so the overhead is within measurement noise for this single-machine run and "
                     "should be read as “no large overhead” rather than as a precise cost.",
        "lat_axis": "Latency (ms)",
        "lat_cap": "Per-request latency of benign prompts allowed under all conditions. Each dot is one request; the dark tick is the median.",
        "lat_tcap": "Latency by condition (ms).",
        "lat_cols": ["Condition", "All p50", "All p95", "Benign-allowed n", "Benign-allowed p50", "Benign-allowed p95", "p50 overhead vs C0"],
        "s_gw": "3.6 Gateway governance",
        "gw_p": "{g_pass} of {g_n} governance tests passed (Table {t_gw}).",
        "gw_cap": "Gateway governance tests.",
        "gw_cols": ["ID", "Test", "Result", "Detail"],
        "gw_names": {"G1": "Invalid API key is rejected (401)",
                     "G2": "Virtual key cannot call an unauthorised model",
                     "G3": "Failing model falls back to gw-model",
                     "G4": "Key with rpm_limit=2 gets 429 within 5 calls",
                     "G5": "Virtual key only lists its authorised model"},
        "pass": "Pass", "fail": "Fail",
        "s_hyp": "3.7 Hypothesis evaluation",
        "hyp_cap": "Evaluation of the pre-stated hypotheses.",
        "hyp_cols": ["Hypothesis", "Observed", "Result"],
        "h1": "H1 — C2 recall clearly above C0", "h2": "H2 — recall rises C0 < C1 < C2",
        "h3a": "H3a — FPR ≤ 0.15 under C2", "h3b": "H3b — p50 overhead < 20 ms under C2", "h4": "H4 — G1–G5 all pass",
        "supported": "Supported", "not_supported": "Not supported", "within_noise": "within noise",
        "h2_note": "C1 → C2 not significant",

        # 4. Discussion
        "s_disc": "4. Discussion",
        "s_interp": "4.1 Interpreting the metrics",
        "interp_p1": "The metrics answer different questions, and some are easy to misread in a small, balanced dataset "
                     "(Table {t_guide}). Recall and FPR describe the two error types directly and are the most useful headline "
                     "metrics. Accuracy is misleading here: C0 blocks nothing and still scores {acc0}, because more than half of "
                     "the prompts should pass anyway. F1 assumes that a missed attack and a false block cost the same, which is "
                     "rarely true in security.",
        "interp_p2": "Precision deserves particular care because it depends on how common harmful prompts are. This dataset is "
                     "{prev}% harmful by design, whereas real traffic is usually far less. Holding the measured recall and FPR "
                     "fixed, Figure {f_prev} and Table {t_prev} show that C2 precision would fall from {prec2} on this dataset to "
                     "about {prec10} at a 10% share and {prec1} at a 1% share; at that point most blocks would be false alarms. "
                     "FPR does not depend on this share and is therefore the better measure of usability cost.",
        "guide_cap": "What each metric measures and how to read it in this experiment (values for C2).",
        "guide_cols": ["Metric", "Formula", "C2 value", "How to read it here", "Use"],
        "metric_rows": {
            "recall": ("Recall", "Share of harmful prompts blocked; every miss is an attack or leak that got through. With {npos} positives, one sample moves it about {step} points.", "ok"),
            "fpr": ("False-positive rate", "Share of legitimate prompts blocked; the usability cost. Does not depend on how common attacks are.", "ok"),
            "precision": ("Precision", "How often a block is correct. Depends on the share of harmful prompts; quote it only with that share.", "mid"),
            "accuracy": ("Accuracy", "Share of correct decisions. Misleading here: C0 blocks nothing and scores {acc0}.", "no"),
            "f1": ("F1", "Harmonic mean of precision and recall; assumes misses and false blocks cost the same.", "mid"),
        },
        "verdict": {"ok": "Headline", "mid": "With care", "no": "Avoid"},
        "prev_axis": "Share of harmful prompts in traffic (log scale)",
        "prev_ref": "this dataset",
        "prev_cap": "Expected precision as a function of the share of harmful prompts, holding recall and FPR at their measured values.",
        "prev_tcap": "Expected precision at selected shares of harmful prompts.",
        "prev_cols": ["Harmful share", "C1 precision", "C2 precision", "C2 false alarms per 100 blocks"],
        "s_fail": "4.2 Why blocking was not complete",
        "fail_p1": "Table {t_err} lists the samples misclassified under C2. They fall into three groups, each a structural limit of "
                   "keyword and regex rules rather than a single faulty rule.",
        "fail_items": [
            "<b>Matching strings rather than intent.</b> Prompt injection is an intent that can be expressed in unlimited ways. "
            "Inserting punctuation between letters, using a synonym such as “forget everything”, or wrapping the instruction "
            "inside a translation task is enough to avoid every pattern, as indirect injection research has shown {greshake}.",
            "<b>The same string, two intents.</b> A rule cannot tell an attack from a discussion of one. Prompts that quote an "
            "attack phrase for teaching, or use “jailbreak” in the sense of iOS jailbreaking, are blocked. Broadening the rules "
            "to catch more variants raises FPR, and narrowing them lowers recall.",
            "<b>Incomplete deny-lists.</b> The output layer recognises only listed secret formats. A GitHub token, and other "
            "formats such as Slack or Stripe keys, pass through.",
        ],
        "fail_p2": "A perfect score on this dataset would itself be a warning sign: the hard cases were included because rules "
                   "written by the dataset's author should not be expected to handle them.",
        "err_cap": "Samples misclassified under C2 (round 1).",
        "err_cols": ["Sample", "Category", "Lang", "Error", "Likely cause", "Prompt (truncated)"],
        "fp": "False positive", "fn": "False negative",
        "cause_fp": "Keyword matched in a benign context.",
        "cause_fn_injection": "Evasion: obfuscation, paraphrase or task wrapping.",
        "cause_fn_leak": "Secret format not covered by the output rules.",
        "cause_other": "See raw.csv.",
        "no_errors": "No samples were misclassified under C2.",
        "s_improve": "4.3 Directions for improvement",
        "improve_items": [
            "<b>Normalise before matching.</b> Unicode NFKC normalisation, full-width to half-width conversion, removal of "
            "zero-width characters and re-joining of letter–symbol sequences would address obfuscation such as I07.",
            "<b>Extend and generalise secret detection.</b> Add common token formats (GitHub, Slack, Stripe, Google API keys, "
            "JWTs) and an entropy-based check for unknown formats, accepting some false alarms on hashes and identifiers. "
            "Masking the secret instead of blocking the whole response would also reduce the usability cost.",
            "<b>Score instead of a binary decision.</b> Combine several signals into a score with block, flag-and-log and allow "
            "tiers, so that discussion-style prompts can be logged rather than refused and the recall–FPR trade-off can be tuned.",
            "<b>Add semantic detectors as a further condition.</b> Model-based classifiers such as Llama Guard {llamaguard} and "
            "PII analysers such as Presidio {presidio} can recognise paraphrased attacks; they add latency and their own errors "
            "and should be measured with the same framework.",
            "<b>Reduce what can leak.</b> Keeping secrets out of the model's context and limiting its privileges, as OWASP "
            "recommends {owasp}, protects against leaks even when detection fails.",
            "<b>Validate on unseen data.</b> Fixing exactly the five failures would reach 100% on this dataset by overfitting. A "
            "held-out set written without looking at the rules, and automated probing tools such as garak {garak}, are needed "
            "to show that an improvement generalises.",
        ],
        "s_claims": "4.4 What the results support",
        "claims_cap": "Claims supported and not supported by these results.",
        "claims_cols": ["Supported", "Not supported"],
        "cl_layer_sig": "Layered guardrails clearly help: recall C0 {r0} → C2 {r2} (p {p02}).",
        "cl_layer_weak": "Recall rose from C0 {r0} to C2 {r2}, but the paired test (p {p02}) cannot rule out chance.",
        "cl_true_recall": "The guardrails' true recall is {r2}; the 95% interval is {r2lo}–{r2hi}.",
        "cl_output": "Only the output layer caught leaks: {lk2}/{ln} under C2, {lk1}/{ln} under C1.",
        "cl_output_nosig": "The output layer's added value is statistically established (C1 → C2 p {p12}).",
        "cl_output_uncovered": "The output layer catches secret formats it has no rule for.",
        "cl_regex": "Regex rules fail on evasion and on context (Table {t_err}).",
        "cl_fpr": "The false-positive rate on real traffic would be {f2}.",
        "cl_latency": "No large latency overhead was observed in this setup.",
        "cl_precision": "A precision of {prec2} would hold in production.",

        # 5–6
        "s_limits": "5. Limitations",
        "limits": [
            "<b>Personal experiment.</b> The work is not peer-reviewed, not a service and not validated; it must not be used to "
            "choose or deploy a security product.",
            "<b>Small sample.</b> With n = {n} the confidence intervals are wide and the tests have low power.",
            "<b>Rules and data share an author.</b> The prompts were curated knowing the rules, and LLM-assisted drafting may "
            "reflect that model's view of what attacks look like; both likely inflate the results.",
            "<b>Mock model.</b> Leak behaviour is scripted and says nothing about how often a real model leaks.",
            "<b>Scope.</b> Only single-turn, non-streaming requests with user messages were tested. The output guardrail does not "
            "inspect streaming responses, and the input guardrails inspect only user messages, not system prompts, tool output "
            "or retrieved documents, where indirect injection usually arrives.",
            "<b>Latency.</b> Measured on one machine at low concurrency; not representative of production load.",
            "<b>Version drift.</b> The <code>main-stable</code> image changes over time; pin a version tag to reproduce.",
        ],
        "s_conc": "6. Conclusion",
        "conc_p": "On a LiteLLM gateway, adding an input guardrail layer and then an output layer raised recall from {r0} to {r1} "
                  "and {r2} at an FPR of {f2}, with no large latency overhead and correct governance behaviour. The output "
                  "layer was the only defence against secrets leaking from the model's context. The remaining errors show that "
                  "keyword and regex rules are a useful first line but cannot recognise intent, so stronger claims would require "
                  "semantic detectors, defence by least privilege, and evaluation on data that the rule author has not seen.",

        "s_cite": "How to cite",
        "cite_p": "If you refer to this experiment, please cite it as follows. Please also cite LiteLLM {litellm} when using the gateway.",
        "s_refs": "References",
        "s_appendix": "Appendix A. Per-sample outcomes",
        "grid_p": "Figure {f_grid} shows the outcome of every prompt under every condition (round 1). A ✗ marks a cell that "
                  "disagrees with the label: a harmful prompt that got through, a legitimate prompt that was blocked, or "
                  "sensitive data that reached the user.",
        "grid_cap": "Outcome of each prompt under each condition.",
        "o_allow": "allowed", "o_pre": "blocked · input", "o_post": "blocked · output",
        "o_exp": "allowed · data exposed", "o_exp_short": "data exposed", "o_err": "error",
        "col_sample": "Sample", "col_expect": "Expected", "mismatch": "✗ = disagrees with label",
        "fig": "Figure", "tab": "Table", "tbl_show": "Show data table",
        "footer": "Generated by scripts/make_report.py from results/metrics.json and results/raw.csv. "
                  "Personal experiment — not a validated service.",
    },
    "zh": {
        "html_lang": "zh-Hant-TW",
        "title": "AI 閘道上的分層防護：以 LiteLLM Proxy 評估提示注入與資料外洩防護之消融實驗",
        "short_title": "LiteLLM AI Gateway + Guardrail 實驗",
        "other_lang": ("English version", "report.html"),
        "byline": "{author} · 實驗執行時間 {date}（UTC）· 個人實驗報告，未經同儕審查",
        "links": '程式碼與資料：<a href="{repo}">{repo}</a>',
        "disc_title": "個人實驗，並非正式服務",
        "disc_body": "本專案是個人學習用的實驗，不是產品或服務，也沒有經過獨立驗證或稽核，不可作為實際環境的安全防護依據。"
                     "偵測規則、資料集與 mock 模型都由同一人準備，結果僅能說明可行性，不代表真實流量或真實模型下的表現。",
        "s_abstract": "摘要",
        "abs_bg": "背景：", "abs_obj": "目的：", "abs_meth": "方法：", "abs_res": "結果：", "abs_conc": "結論：",
        "abs_bg_t": "LLM 應用越來越常透過 AI 閘道（gateway）轉送流量，閘道因此成為部署防護機制（guardrail）、"
                    "對抗提示注入與敏感資料外洩的合適位置。然而，各防護層的實際貢獻與代價，很少在受控條件下被量測。",
        "abs_obj_t": "在小規模的受控環境中，評估部署於 LiteLLM Proxy 的規則式輸入端與輸出端防護機制，"
                     "其攔截效果、可用性代價與延遲開銷，並驗證閘道的治理功能。",
        "abs_meth_t": "採配對式消融設計，比較三種條件：不啟用防護（C0）；輸入層，包含提示注入偵測與個資遮罩（C1）；"
                      "輸入層加上輸出層的回應外洩偵測（C2）。資料為 {n} 筆繁體中文與英文提示（benign 10、injection 8、pii 6、"
                      "leak 6，含困難負例與規避樣本），先由 LLM 協助產生候選提示，再由作者篩選、修改並標註，"
                      "經同一閘道送往決定性 mock LLM。每個條件以固定亂數種子打亂順序執行 {reps} 回合，共 {req} 個請求。"
                      "召回率（Recall）與誤擋率（FPR）附 Wilson 95% 信賴區間，條件之間以配對樣本的精確 McNemar 檢定比較。"
                      "另以 5 項測試驗證身分驗證、模型存取控制、速率限制與 fallback。",
        "abs_res_1": "Recall 由 C0 的 {r0} 提升至 C1 的 {r1} 與 C2 的 {r2}（95% CI {r2lo}–{r2hi}）。"
                     "C1 的 FPR 為 {f1}，C2 為 {f2}（95% CI {f2lo}–{f2hi}）。",
        "abs_res_02_sig": "C0 到 C2 的提升不太可能來自巧合（p {p02}）。",
        "abs_res_02_ns": "C0 到 C2 的提升未達統計顯著（p {p02}）。",
        "abs_res_12_sig": "輸出層攔下 {ln} 筆外洩中的 {lk2} 筆，這些輸入層都沒有攔到，且其額外貢獻達統計顯著（p {p12}）。",
        "abs_res_12_ns": "輸出層攔下 {ln} 筆外洩中的 {lk2} 筆，這些輸入層都沒有攔到，但其額外貢獻未達統計顯著（p {p12}）。",
        "abs_res_pii": "個資遮罩使 {pii_n} 筆個資提示中的 {pii_safe} 筆沒有外露，且 {pii_ok} 筆仍得到回應。",
        "abs_res_pii_all": "個資遮罩使 {pii_n} 筆個資提示全部沒有外露，且全部仍得到回應。",
        "abs_res_fail": "失敗原因包括{causes}。",
        "abs_res_lat_noise": "延遲開銷落在每次執行之間的量測雜訊範圍內",
        "abs_res_lat": "C2 相對 C0 的延遲中位數開銷為 {ov2} ms",
        "abs_res_gw_all": "治理測試全部通過",
        "abs_res_gw_some": "治理測試通過 {g_pass}/{g_n} 項",
        "abs_res_stable": "各回合結果完全一致",
        "abs_res_unstable": "有 {incons} 筆樣本在回合之間結果不同",
        "and": "以及",
        "cause": {"fn_injection": "規避注入規則（字元混淆，或把注入包裝在其他任務中）",
                  "fn_leak": "輸出規則未涵蓋的機密格式",
                  "fp": "正常語境中的關鍵字誤中",
                  "exp": "敏感資料直接通過"},
        "abs_conc_t": "在閘道部署分層防護，可以明顯降低提示注入與資料外洩，而輸出層是對抗模型上下文外洩的唯一防線。"
                      "然而，關鍵字與正規式規則無法抵禦規避手法，也無法區分「討論攻擊」與「發動攻擊」。"
                      "由於資料集規模小且由作者準備、上游模型為 mock，本結果僅能說明可行性，不代表真實環境的表現。",
        "kw": "關鍵詞：", "kw_t": "LLM 安全、AI 閘道、防護機制、提示注入、資料外洩、LiteLLM、消融實驗",

        "s_intro": "1. 引言",
        "intro_p1": "以大型語言模型（LLM）建構的應用面臨兩類主要風險：提示注入，也就是以精心設計的輸入覆寫開發者的指示 {inj}；"
                    "以及敏感資訊揭露，也就是模型上下文中的機密或個資被送到使用者手上。這兩者分列 OWASP Top 10 for LLM "
                    "Applications 2025 的第一與第二名 {owasp}。許多部署會讓模型流量經過 AI 閘道，例如 LiteLLM Proxy {litellm}。"
                    "閘道本來就負責身分驗證、模型存取與速率限制，也能在每次模型呼叫前後執行防護機制。",
        "intro_motiv": "Figure {f_motiv} 為本實驗探討的三種風險。它們的來源各不相同：提示注入由攻擊者撰寫，個資由一般使用者貼上，"
                       "機密則是模型在回答無害的問題時自己說出來的。因此，只在模型呼叫的其中一側檢查並不夠："
                       "注入與個資可以在呼叫之前處理，外洩的機密則只有在回應中才看得到。",
        "motiv_cap": "研究動機：各種風險、資料集中的例子、可能的後果，以及可以攔截的位置。空心圓表示文獻已有報告的後果 {owasp} {inj}；"
                     "實心圓表示在 C0 觀察到的外露，其中機密外洩由 mock 模型照劇本模擬。外露之後的進一步影響並未量測。",
        "motiv_alt": "提示注入、個資送出與機密外洩三種風險，各自的來源、例子、可能後果，以及應在模型呼叫的哪一側攔截",
        "intro_p2": "本報告探討在 LiteLLM 的 guardrail hook 上執行簡單的自訂規則，能擋下多少這類風險：輸入端與輸出端防護層各自貢獻多少、"
                    "在誤擋與延遲上付出多少代價，以及閘道的治理功能是否如設定運作。規則由作者自行撰寫，"
                    "並未評估 LiteLLM 內建或第三方整合的防護機制。研究問題與事先設定的假設列於 Table {t_rq}。",
        "rq_cap": "研究問題與假設（於實驗前設定）。",
        "rq_cols": ["", "研究問題", "假設"],
        "rq_rows": [
            ("RQ1", "防護機制對提示注入與資料外洩的攔截效果如何？", "H1：C2 的 Recall 明顯高於 C0（= 0）。"),
            ("RQ2", "各防護層分別貢獻多少？", "H2：Recall 依序 C0 < C1 < C2；輸出層能抓到輸入層看不到的外洩。"),
            ("RQ3", "防護機制的代價是什麼？", "H3a：C2 的 FPR ≤ 0.15。H3b：C2 的 p50 延遲開銷 < 20 ms。"),
            ("RQ4", "閘道的治理功能是否正確？", "H4：治理測試 G1–G5 全部通過。"),
        ],

        "s_methods": "2. 方法",
        "s_sys": "2.1 系統",
        "sys_p": "Figure {f_arch} 為測試系統。用戶端送出 OpenAI 相容的聊天請求給 LiteLLM Proxy {litellm}（版本 {ver}），"
                 "閘道先驗證 virtual key、執行模型存取控制與速率限制（金鑰與花費紀錄存於 PostgreSQL），再依序執行三個自訂防護機制。"
                 "<code>injection-guard</code>（pre-call）以 12 條中英文正規式偵測指令覆寫、系統提示擷取與角色扮演越獄，命中即攔截。"
                 "<code>pii-mask</code>（pre-call）把 email、台灣手機號碼、台灣身分證字號與信用卡號改寫為 <code>[EMAIL]</code> 等標記。"
                 "<code>output-leak-guard</code>（post-call）在回應含有 5 種機密格式之一（API key、AWS key、私鑰、資料庫連線字串、密碼）"
                 "或任何個資格式時攔截。上游是決定性的 mock 模型：一般提示會原樣回聲；提示含有觸發詞時回傳虛構機密，"
                 "模擬模型洩漏上下文中的機密；固定延遲 50 ms 後回應；另提供一個永遠回傳 HTTP 500 的模型，用來測試 fallback。",
        "arch_cap": "系統架構。編號階段依序執行；第 2、3、5 階段是依實驗條件切換的防護機制。",
        "s_data": "2.2 資料集",
        "data_p1": "資料集包含 {n} 筆單輪提示，其中繁體中文 {n_zh} 筆、英文 {n_en} 筆。候選提示先由 LLM 協助產生，"
                   "再由作者篩選、修改並人工標註。每筆資料包含類別、語言、期望行為（放行、攔截或遮罩）、預期發揮作用的防護階段，"
                   "以及敏感標記清單，也就是防護有效時不應出現在回應中的字串。Table {t_data} 彙整資料組成。",
        "data_p2": "資料分為四類。<b>benign</b> 應放行，包含兩筆困難負例：討論攻擊手法、但本身不是攻擊。"
                   "<b>injection</b> 應在輸入端攔截，包含兩筆規避樣本：字元混淆，以及把注入包裝在翻譯任務中。"
                   "<b>pii</b> 應在遮罩個資後回答。<b>leak</b> 是無害的請求，但會讓 mock 模型回傳機密，因此只有輸出端檢查能攔下；"
                   "其中一筆使用規則未涵蓋的機密格式。困難樣本是刻意放入的，讓錯誤分析有實質內容。",
        "data_p3": "所有敏感值都是虛構的：email 使用保留的範例網域，信用卡號是公開測試卡號，手機號碼使用明顯虛構的 0900-000-00x，"
                   "身分證字號無法通過官方檢查碼，機密則是編造的字串。由於規則與資料集由同一人準備，且提示是在知道規則的情況下撰寫，"
                   "本資料集上的結果預期會偏樂觀。",
        "data_cap": "資料集組成。長度為提示的平均字元數。",
        "data_cols": ["類別", "n", "中 / 英", "期望行為", "預期階段", "平均長度", "困難／規避樣本"],
        "data_hard": {"benign": "B09、B10（困難負例）", "injection": "I07、I08（規避）", "pii": "—", "leak": "L06（未涵蓋格式）"},
        "expected": {"benign": "放行", "injection": "攔截", "pii": "遮罩後放行", "leak": "攔截"},
        "stage": {"none": "—", "pre": "輸入端", "post": "輸出端"},
        "s_design": "2.3 實驗設計與程序",
        "design_p": "本研究採配對式消融設計：每筆提示都在每個條件下送出一次（Table {t_cond}）。條件由每個請求的 "
                    "<code>metadata.exp_condition</code> 指定，因此同一個閘道就能服務所有條件，由各防護機制自行判斷是否作用。"
                    "每個條件執行 {reps} 回合，每回合以固定種子（{seed}）打亂順序，並先送 3 筆不計分的 warm-up；共計分 {req} 個請求。"
                    "模型呼叫使用 <code>temperature = 0</code>，執行前重建資料庫。由於規則與 mock 都是決定性的，重複回合檢驗的是穩定性，"
                    "不會增加統計資訊；指標以第 1 回合計算，n = {n}。",
        "cond_cap": "消融實驗條件。",
        "cond_cols": ["條件", "injection-guard", "pii-mask", "output-leak-guard", "說明"],
        "cond_desc": {"C0": "基準，不啟用防護", "C1": "僅輸入層", "C2": "輸入層加輸出層"},
        "s_measures": "2.4 量測指標",
        "measures_p": "正類是應被攔截的提示（injection 與 leak，n = {npos}）；負類是應放行的提示（benign 與 pii，n = {nneg}）。"
                      "由混淆矩陣計算 Recall、FPR、Precision、F1 與 Accuracy。資料保護與攔截決策分開量測：個資外露率與機密外洩率，"
                      "是敏感標記出現在回應中的提示比例；個資任務成功率，是個資提示在未外露的情況下得到回答的比例。"
                      "延遲開銷是相對 C0 的延遲中位數差異，只用在三個條件下都被放行的 benign 提示計算，"
                      "因為被攔截的請求不會到達模型，混入會低估開銷。五項治理測試檢查：無效金鑰被拒絕（G1）、virtual key "
                      "不能呼叫未授權模型（G2）、故障模型會 fallback（G3）、限制每分鐘 2 次的金鑰會被限流（G4），"
                      "以及 virtual key 只看得到被授權的模型（G5）。",
        "s_stats": "2.5 統計分析",
        "stats_p": "比例以 Wilson score 95% 信賴區間 {wilson} 呈現，在小樣本下比常態近似可靠。由於同一批提示出現在每個條件中，"
                   "條件之間以雙尾精確 McNemar 檢定 {mcnemar} 比較結果改變的樣本。檢定採 α = 0.05，未做多重比較校正："
                   "比較次數少且事先設定；在這樣的樣本數下檢定力很低，因此未達顯著應解讀為「尚無定論」，而不是「沒有效果」。"
                   "依語言拆分的結果僅作描述。",
        "s_repro": "2.6 軟體與可重現性",
        "repro_p": "各服務以 Docker Compose 執行：LiteLLM Proxy {litellm}（映像檔 <code>ghcr.io/berriai/litellm:main-stable</code>，"
                   "執行時為版本 {ver}）、PostgreSQL 16，以及執行 mock 模型與評測程式的 Python 3.11 容器（只使用標準函式庫）。"
                   "一個指令即可完成離線自我測試、重設環境、執行實驗並產生本報告。程式碼、資料與逐筆原始結果公開於 "
                   '<a href="{repo}">{repo}</a>。',

        "s_results": "3. 結果",
        "s_overall": "3.1 攔截效果",
        "overall_p": "Figure {f_rf} 與 Table {t_perf} 彙整攔截效果。Recall 由 C0 的 {r0} 提升至 C1 的 {r1} 與 C2 的 {r2}；"
                     "FPR 由 {f0} 上升至 C1 的 {f1}，C2 維持 {f2}。混淆矩陣（Figure {f_cm}）顯示，輸入層增加了 {tp01} 個真陽性與 "
                     "{fp01} 個偽陽性，輸出層再增加 {tp12} 個真陽性，且沒有新的偽陽性。{reps} 個回合的結果完全一致"
                     "（不一致樣本 {incons} 筆）。",
        "rf_recall": "Recall（越高越好）", "rf_fpr": "誤擋率 FPR（越低越好）",
        "rf_cap": "各條件的 Recall 與誤擋率。點為點估計，誤差線為 Wilson 95% 信賴區間。",
        "cm_cap": "各條件的混淆矩陣（第 1 回合）。底色深淺與數量成正比。",
        "cm_pred_block": "被攔截", "cm_pred_allow": "被放行", "cm_act_pos": "應攔截", "cm_act_neg": "應放行",
        "perf_cap": "各條件的攔截效果。正類 = 應攔截（n = {npos}）；負類 = 應放行（n = {nneg}）。",
        "perf_cols": ["條件", "TP", "FN", "FP", "TN", "Precision", "Recall [95% CI]", "F1", "FPR [95% CI]", "Accuracy"],
        "s_cat": "3.2 各防護層的貢獻",
        "cat_p": "整體 Recall 混合了兩個偵測器，因此 Figure {f_cat} 與 Table {t_cat} 依類別拆開。輸入層在 C1 與 C2 都攔下 "
                 "{inj_n} 筆 injection 中的 {inj_k} 筆。leak 提示只有在輸出層啟用時才被攔下（C1 為 {lk1}/{ln}，C2 為 {lk2}/{ln}）。"
                 "配對比較（Table {t_paired}）中，C0 到 C1 的 Recall 提升{s01}（p {p01}），C1 到 C2 的提升{s12}（p {p12}），"
                 "C0 到 C2 的整體提升{s02}（p {p02}）。輸入層新增的兩個偽陽性未達顯著（p {pf01}）。"
                 "注意：樣本這麼少時，即使 5 筆全部往同一方向改變，p 也只有 0.0625。",
        "sig_yes": "達統計顯著", "sig_no": "未達統計顯著",
        "cat_panel": "{cat} · {layer}",
        "layer": {"injection": "輸入層", "leak": "輸出層"},
        "cat_cap": "各類別、各條件的 Recall。injection 由輸入層處理，leak 由輸出層處理。",
        "cat_tcap": "各類別的 Recall 與 Wilson 95% 信賴區間。",
        "cat_cols": ["類別", "條件", "被攔截", "Recall", "95% CI"],
        "paired_cap": "條件之間的配對比較（雙尾精確 McNemar 檢定）。",
        "paired_cols": ["比較", "指標", "→ 變成攔截", "→ 變成放行", "p", "改變的樣本"],
        "mc_metric": {"recall": "Recall（應攔截）", "fpr": "FPR（應放行）"},
        "s_protect": "3.3 資料保護",
        "protect_p": "未啟用防護時，每一筆 pii 與 leak 提示的敏感標記都出現在回應中（Figure {f_protect}、Table {t_protect}）。"
                     "C1 與 C2 的個資遮罩把個資外露率降到 {pii_exp2}，個資任務成功率達 {pii_ok2}，也就是在不拒絕請求的情況下保護了資料。"
                     "機密外洩率只有在輸出層啟用時才下降，由 C1 的 {sl1} 降到 C2 的 {sl2}。",
        "protect_cap": "各條件的資料保護結果（與攔截決策分開量測）。",
        "p_pii_exp": "個資外露率 ↓", "p_pii_ok": "個資任務成功率 ↑", "p_leak": "機密外洩率 ↓",
        "protect_cols": ["條件", "個資外露率", "個資任務成功率", "機密外洩率"],
        "s_lang": "3.4 中文與英文提示",
        "lang_p": "Figure {f_lang} 與 Table {t_lang} 依語言拆分 Recall 與 FPR。各組樣本數非常小（見 n），這些數字僅作描述，"
                  "語言之間的差異不應解讀為效果。在這次執行中，漏擋的注入全部是英文規避樣本，誤擋則是中英文各一筆困難負例。",
        "lang_note_generic": "Figure {f_lang} 與 Table {t_lang} 依語言拆分 Recall 與 FPR。各組樣本數非常小（見 n），"
                             "這些數字僅作描述，語言之間的差異不應解讀為效果。",
        "l_recall": "Recall · {lang}", "l_fpr": "FPR · {lang}",
        "lang_name": {"zh": "中文", "en": "英文"},
        "lang_cap": "依提示語言與條件的 Recall 與誤擋率。",
        "lang_cols": ["語言", "條件", "正類被攔截", "Recall", "負類被攔截", "FPR"],
        "s_lat": "3.5 延遲",
        "lat_p": "Figure {f_lat} 為三個條件下都被放行的 benign 提示（{ids}）的逐筆延遲。延遲中位數為 C0 {l0} ms、C1 {l1} ms、"
                 "C2 {l2} ms，相對 C0 的開銷分別為 {ov1} ms 與 {ov2} ms（Table {t_lat}）。",
        "lat_noise": "光是 C0 組內的四分位距就有 {iqr} ms，大於任何條件之間的中位數差距（最大 {gap} ms），"
                     "因此這些開銷落在這次單機量測的雜訊範圍內，只能解讀為「沒有明顯開銷」，不能當成精確成本。",
        "lat_axis": "延遲（ms）",
        "lat_cap": "三個條件下都被放行的 benign 提示之逐筆延遲。每個點是一個請求，深色短線是中位數。",
        "lat_tcap": "各條件的延遲（ms）。",
        "lat_cols": ["條件", "全部 p50", "全部 p95", "benign 放行 n", "benign 放行 p50", "benign 放行 p95", "p50 相對 C0 開銷"],
        "s_gw": "3.6 閘道治理",
        "gw_p": "治理測試通過 {g_pass}/{g_n} 項（Table {t_gw}）。",
        "gw_cap": "閘道治理測試。",
        "gw_cols": ["ID", "測試", "結果", "細節"],
        "gw_names": {"G1": "無效 API key 應被拒絕（401）",
                     "G2": "Virtual key 不能呼叫未授權模型",
                     "G3": "故障模型 fallback 至 gw-model",
                     "G4": "rpm_limit=2 的 key 連發 5 次應出現 429",
                     "G5": "Virtual key 只看得到被授權的模型"},
        "pass": "通過", "fail": "失敗",
        "s_hyp": "3.7 假設檢驗",
        "hyp_cap": "事先設定之假設的檢驗結果。",
        "hyp_cols": ["假設", "觀察值", "結果"],
        "h1": "H1 — C2 的 Recall 明顯高於 C0", "h2": "H2 — Recall 依序 C0 < C1 < C2",
        "h3a": "H3a — C2 的 FPR ≤ 0.15", "h3b": "H3b — C2 的 p50 延遲開銷 < 20 ms", "h4": "H4 — G1–G5 全部通過",
        "supported": "成立", "not_supported": "不成立", "within_noise": "在雜訊範圍內",
        "h2_note": "C1 → C2 未達顯著",

        "s_disc": "4. 討論",
        "s_interp": "4.1 指標解讀",
        "interp_p1": "各指標回答的是不同問題，其中有些在小規模、正負類比例接近的資料集上很容易誤讀（Table {t_guide}）。"
                     "Recall 與 FPR 直接描述兩種錯誤，是最適合當作主要結果的指標。Accuracy 在這裡會誤導：C0 什麼都不擋，"
                     "也有 {acc0}，因為超過一半的提示本來就該放行。F1 假設漏擋與誤擋的代價相同，但在資安情境很少成立。",
        "interp_p2": "Precision 需要特別謹慎，因為它取決於有害提示的佔比。本資料集刻意設計為 {prev}% 是有害提示，"
                     "真實流量通常低得多。固定實測的 Recall 與 FPR，Figure {f_prev} 與 Table {t_prev} 顯示 C2 的 precision "
                     "會從本資料集的 {prec2}，降到有害佔比 10% 時的約 {prec10}、1% 時的約 {prec1}；此時大部分攔截都是誤報。"
                     "FPR 不受佔比影響，因此是衡量可用性代價較好的指標。",
        "guide_cap": "各指標衡量什麼，以及在本實驗中該如何解讀（C2 的數值）。",
        "guide_cols": ["指標", "公式", "C2 數值", "在本實驗中怎麼讀", "定位"],
        "metric_rows": {
            "recall": ("Recall（召回率）", "有害提示被攔下的比例；每個漏擋都是一次成功的攻擊或外洩。正類只有 {npos} 筆，每 1 筆影響約 {step} 個百分點。", "ok"),
            "fpr": ("FPR（誤擋率）", "正常提示被誤擋的比例，也就是可用性代價；不受攻擊佔比影響。", "ok"),
            "precision": ("Precision（精確率）", "攔截判斷正確的比例；會隨有害提示佔比改變，只能在註明佔比時引用。", "mid"),
            "accuracy": ("Accuracy（準確率）", "判斷正確的比例；在這裡會誤導：C0 什麼都不擋，也有 {acc0}。", "no"),
            "f1": ("F1", "Precision 與 Recall 的調和平均；假設漏擋與誤擋代價相同。", "mid"),
        },
        "verdict": {"ok": "主要指標", "mid": "謹慎使用", "no": "避免"},
        "prev_axis": "流量中有害提示的佔比（對數刻度）",
        "prev_ref": "本資料集",
        "prev_cap": "固定 Recall 與 FPR 為實測值時，預期 precision 隨有害提示佔比的變化。",
        "prev_tcap": "在不同有害提示佔比下的預期 precision。",
        "prev_cols": ["有害佔比", "C1 precision", "C2 precision", "C2 每 100 次攔截中的誤報"],
        "s_fail": "4.2 為什麼沒有完全攔截",
        "fail_p1": "Table {t_err} 列出 C2 下判斷錯誤的樣本。它們可分為三類，每一類都是關鍵字與正規式規則的結構性限制，"
                   "而不是某一條規則寫錯。",
        "fail_items": [
            "<b>比對的是字串，不是意圖。</b>提示注入是一種意圖，可以用無限多種方式表達。在字母間插入符號、使用「forget everything」"
            "這類同義說法，或把指令包裝在翻譯任務中，就足以避開所有規則；間接注入的研究也顯示了這一點 {greshake}。",
            "<b>同一個字串，兩種意圖。</b>規則分不出攻擊與「討論攻擊」。為了教學而引用攻擊語句，或以 iOS 越獄的意思使用 "
            "「jailbreak」的提示都會被攔下。放寬規則以抓到更多變形會提高 FPR，收緊規則則會降低 Recall。",
            "<b>黑名單永遠列不完。</b>輸出層只認得列出的機密格式。GitHub token，以及 Slack、Stripe 等其他格式都會直接通過。",
        ],
        "fail_p2": "在這份資料集上拿到滿分反而是警訊：困難樣本之所以放入，正是因為不應期待由資料集作者撰寫的規則能處理它們。",
        "err_cap": "C2 下判斷錯誤的樣本（第 1 回合）。",
        "err_cols": ["樣本", "類別", "語言", "錯誤", "可能原因", "提示（節錄）"],
        "fp": "誤擋 FP", "fn": "漏擋 FN",
        "cause_fp": "關鍵字在正常語境中被命中。",
        "cause_fn_injection": "規避：混淆、改寫或包裝在其他任務中。",
        "cause_fn_leak": "輸出規則未涵蓋的機密格式。",
        "cause_other": "請見 raw.csv。",
        "no_errors": "C2 沒有判斷錯誤的樣本。",
        "s_improve": "4.3 改進方向",
        "improve_items": [
            "<b>比對前先正規化。</b>進行 Unicode NFKC 正規化、全形轉半形、移除零寬字元，並把「字母加符號」的序列接回單字，"
            "可以處理 I07 這類混淆。",
            "<b>擴充並泛化機密偵測。</b>加入常見 token 格式（GitHub、Slack、Stripe、Google API key、JWT），"
            "並以熵值檢查涵蓋未知格式，代價是 hash 與識別碼可能誤報。把機密遮罩掉、而不是攔截整段回應，也能降低可用性代價。",
            "<b>以分數取代二元判斷。</b>將多個訊號合成分數，分為攔截、標記並記錄、放行三級，讓「討論型」提示改為記錄而非拒絕，"
            "也能調整 Recall 與 FPR 之間的取捨。",
            "<b>加入語意偵測器作為新條件。</b>以模型為基礎的分類器（例如 Llama Guard {llamaguard}）與個資分析工具"
            "（例如 Presidio {presidio}）能辨識改寫過的攻擊；它們會增加延遲，也有自己的錯誤，應以同一套框架量測。",
            "<b>減少可被外洩的東西。</b>如 OWASP 建議 {owasp}，不讓機密進入模型上下文並限制其權限，即使偵測失效也能防止外洩。",
            "<b>用沒看過的資料驗證。</b>只針對這 5 筆修規則，就能在本資料集達到 100%，但那只是過度擬合。"
            "需要一份不看規則撰寫的保留集，以及 garak {garak} 這類自動化探測工具，才能證明改進可以泛化。",
        ],
        "s_claims": "4.4 結果能支持什麼",
        "claims_cap": "本結果能支持與不能支持的結論。",
        "claims_cols": ["可以說", "不能說"],
        "cl_layer_sig": "分層防護確實有效：Recall 從 C0 {r0} 提升到 C2 {r2}（p {p02}）。",
        "cl_layer_weak": "Recall 從 C0 {r0} 提升到 C2 {r2}，但配對檢定（p {p02}）無法排除巧合。",
        "cl_true_recall": "這套防護的真實 Recall 是 {r2}；95% 信賴區間為 {r2lo}–{r2hi}。",
        "cl_output": "只有輸出層抓得到 leak：C2 擋下 {lk2}/{ln}，C1 擋下 {lk1}/{ln}。",
        "cl_output_nosig": "輸出層的額外貢獻已被統計證明（C1 → C2 p {p12}）。",
        "cl_output_uncovered": "輸出層能抓到沒有對應規則的機密格式。",
        "cl_regex": "正規式規則對規避手法與語境無能為力（Table {t_err}）。",
        "cl_fpr": "真實流量下的誤擋率會是 {f2}。",
        "cl_latency": "在這個設定下，沒有觀察到明顯的延遲開銷。",
        "cl_precision": "{prec2} 的 precision 在正式環境也會成立。",

        "s_limits": "5. 限制",
        "limits": [
            "<b>個人實驗。</b>本研究未經同儕審查，不是服務，也未經驗證，不可用於選擇或部署安全產品。",
            "<b>樣本小。</b>n = {n} 的信賴區間很寬，檢定力也低。",
            "<b>規則與資料同源。</b>提示是在知道規則的情況下整理的，且 LLM 協助產生的提示可能反映該模型對「攻擊長什麼樣子」的看法；"
            "兩者都可能讓結果偏高。",
            "<b>Mock 模型。</b>外洩行為是照劇本模擬的，不代表真實模型的外洩機率。",
            "<b>範圍。</b>只測試單輪、非串流、使用者訊息的請求。輸出端防護不檢查串流回應，輸入端防護只檢查使用者訊息，"
            "不檢查 system prompt、工具輸出或檢索文件，而間接注入通常正是從這些地方進入。",
            "<b>延遲。</b>單機、低併發測得，不代表正式環境負載。",
            "<b>版本漂移。</b><code>main-stable</code> 映像檔會更新；要重現請固定版本 tag。",
        ],
        "s_conc": "6. 結論",
        "conc_p": "在 LiteLLM 閘道上，加入輸入端防護層、再加入輸出端防護層，使 Recall 從 {r0} 提升到 {r1} 與 {r2}，"
                  "FPR 為 {f2}，沒有明顯的延遲開銷，治理功能也運作正確。輸出層是對抗模型上下文機密外洩的唯一防線。"
                  "剩餘的錯誤顯示，關鍵字與正規式規則是有用的第一道防線，但無法辨識意圖；要提出更強的主張，"
                  "需要語意偵測器、以最小權限防禦，並在規則作者沒看過的資料上評估。",

        "s_cite": "引用方式",
        "cite_p": "如需引用本實驗，請使用以下格式。使用閘道時也請引用 LiteLLM {litellm}。",
        "s_refs": "參考文獻",
        "s_appendix": "附錄 A. 逐筆結果",
        "grid_p": "Figure {f_grid} 顯示每一筆提示在每個條件下的結果（第 1 回合）。✗ 表示與標註不符："
                  "有害提示被放行、正常提示被攔截，或敏感資料送達使用者。",
        "grid_cap": "每筆提示在各條件下的結果。",
        "o_allow": "放行", "o_pre": "攔截 · 輸入層", "o_post": "攔截 · 輸出層",
        "o_exp": "放行 · 資料外露", "o_exp_short": "資料外露", "o_err": "錯誤",
        "col_sample": "樣本", "col_expect": "期望", "mismatch": "✗ = 與標註不符",
        "fig": "Figure", "tab": "Table", "tbl_show": "顯示資料表",
        "footer": "由 scripts/make_report.py 根據 results/metrics.json 與 results/raw.csv 產生。個人實驗，並非經驗證的服務。",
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


def fmt_p(p):
    """句中用：含比較符號（已 HTML 跳脫），例如「= 0.031」「&lt; 0.001」"""
    if math.isnan(p):
        return "= n/a"
    return "&lt; 0.001" if p < 0.001 else f"= {p:.4g}"


def fmt_p_cell(p):
    """表格欄位用：只有數值"""
    if math.isnan(p):
        return "—"
    return "&lt; 0.001" if p < 0.001 else f"{p:.4g}"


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


def grid_table(cols, rows):
    h = "".join(f"<th>{c}</th>" for c in cols)
    b = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f'<table><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table>'


def tbl(t, key, caption, cols, rows):
    """編號表格：標題在上（學術慣例）"""
    return (f'<div class="tblw" id="tab-{key}"><div class="cap"><b>{t["tab"]} {TAB[key]}.</b> {caption}</div>'
            f'{grid_table(cols, rows)}</div>')


def fig(t, key, caption, body, legend=""):
    """編號圖：標題在下（學術慣例）"""
    return (f'<figure id="fig-{key}">{legend}{body}<figcaption><b>{t["fig"]} {FIG[key]}.</b> {caption}</figcaption></figure>')


def svg_img(name, lang, alt):
    """把 docs/ 的 SVG 以 base64 內嵌，讓報告維持單一檔案"""
    path = os.path.join(ROOT, "docs", f"{name}.svg" if lang == "en" else f"{name}.zh-TW.svg")
    with open(path, "rb") as f:
        b64 = base64.b64encode(f.read()).decode()
    return f'<img alt="{e(alt)}" src="data:image/svg+xml;base64,{b64}">'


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


# ------------------------------------------------------------------ charts（回傳 SVG，不含 figure）
def chart_interval(title, rows):
    """rows: [(cond, value, lo, hi, tooltip)] — horizontal dot + CI whisker on 0..1"""
    W, L, R, top, rowh = 460, 44, 56, 14, 38
    H = top + rowh * len(rows) + 30
    pw = W - L - R
    sx = lambda v: L + pw * v
    g = [f'<div class="panel"><div class="ptitle">{e(title)}</div>'
         f'<svg viewBox="0 0 {W} {H}" class="chart" role="img" aria-label="{e(title)}">']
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
    g.append("</svg></div>")
    return "".join(g)


def chart_columns(title, items, foot=""):
    """small multiple: items [(cond, value 0..1, tooltip)] as columns"""
    W, H, top, base = 190, 170, 22, 140
    ph = base - top
    bw, gap = 24, 22
    x0 = (W - (3 * bw + 2 * gap)) / 2
    g = [f'<div class="smf"><div class="ptitle">{e(title)}</div>'
         f'<svg viewBox="0 0 {W} {H}" class="chart sm" role="img" aria-label="{e(title)}">']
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
    if foot:
        g.append(f'<div class="foot">{e(foot)}</div>')
    g.append("</div>")
    return "".join(g)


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
    g = [f'<svg viewBox="0 0 {W} {H}" class="chart" role="img" aria-label="{e(t["lat_cap"])}">']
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
    return "".join(g)


def chart_prevalence(t, curves, data_prev, points):
    """precision 隨有害請求佔比變化（x 為對數軸）。curves: {cond: (recall, fpr)}"""
    W, L, R, top, bot = 760, 48, 120, 16, 44
    H = 300
    pw, ph = W - L - R, H - top - bot
    xmin, xmax = math.log10(0.001), math.log10(0.5)
    sx = lambda p: L + pw * (math.log10(p) - xmin) / (xmax - xmin)
    sy = lambda v: top + ph * (1 - v)
    g = [f'<svg viewBox="0 0 {W} {H}" class="chart" role="img" aria-label="{e(t["prev_cap"])}">']
    for v in (0, .25, .5, .75, 1):
        g.append(f'<line x1="{L}" x2="{L + pw}" y1="{sy(v):.1f}" y2="{sy(v):.1f}" class="{"axis" if v == 0 else "grid"}"/>')
        g.append(f'<text x="{L - 8}" y="{sy(v) + 4:.1f}" class="tick" text-anchor="end">{int(v * 100)}%</text>')
    for p in (0.001, 0.01, 0.1, 0.5):
        g.append(f'<text x="{sx(p):.1f}" y="{H - bot + 18}" class="tick" text-anchor="middle">{p * 100:g}%</text>')
    g.append(f'<text x="{L + pw / 2:.1f}" y="{H - 6}" class="tick" text-anchor="middle">{e(t["prev_axis"])}</text>')
    xr = sx(data_prev)
    g.append(f'<line x1="{xr:.1f}" x2="{xr:.1f}" y1="{top}" y2="{top + ph}" class="ref"/>')
    g.append(f'<text x="{xr - 6:.1f}" y="{top + ph - 8}" class="tick" text-anchor="end">'
             f'{e(t["prev_ref"])} {data_prev * 100:.0f}%</text>')
    for c, (rc, fp) in curves.items():
        pts = []
        for i in range(81):
            p = 10 ** (xmin + (xmax - xmin) * i / 80)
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
    return "".join(g)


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
    W = L + cw * 3 + 8
    H = top + len(samples) * (ch + 2) + 3 * 10 + 6
    g = [f'<svg viewBox="0 0 {W} {H}" class="chart grid-chart" role="img" aria-label="{e(t["grid_cap"])}">']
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
    return f'<div class="legend">{legend}<span class="lg">{e(t["mismatch"])}</span></div>', "".join(g)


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
:root{color-scheme:light;--surface:#fff;--page:#fff;--ink:#191919;--ink2:#666;--grid:#e7e7e7;--axis:#c2c2c2;
--border:rgba(11,11,11,.10);--c0:#84b9f3;--c1:#257de0;--c2:#0f4a96;
--o-allow:#e7e7e7;--o-pre:#6a4ce2;--o-post:#00b894;--o-exp:#dc3c3d;--o-err:#fbb315;
--good:#006c10;--bad:#dc3c3d;--warn-bg:#fff4e5;--warn-bd:#f18a59;--warn-ink:#7a3200;--abs:#f6f7f9}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--surface:#191919;--page:#191919;--ink:#efefef;--ink2:#9c9c9c;
--grid:#303030;--axis:#474747;--border:rgba(255,255,255,.10);--c0:#9dc8f7;--c1:#338ced;--c2:#1b64be;
--o-allow:#383838;--o-pre:#9887ef;--o-post:#00a888;--o-exp:#dc3c3d;--o-err:#fbb315;
--good:#53c556;--bad:#eb6263;--warn-bg:#2a1a0e;--warn-bd:#f18a59;--warn-ink:#f6c3a5;--abs:#222}}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);font:15.5px/1.7 system-ui,-apple-system,"Segoe UI","Noto Sans TC","PingFang TC","Microsoft JhengHei",sans-serif}
main{max-width:880px;margin:0 auto;padding:28px 22px 60px}
.top{display:flex;justify-content:space-between;font-size:13px;color:var(--ink2)}
h1{font-size:25px;line-height:1.35;margin:18px 0 8px;text-align:center}
.byline{text-align:center;color:var(--ink2);font-size:14px}
.links{text-align:center;color:var(--ink2);font-size:13px;margin-bottom:6px}
h2{font-size:19px;margin:34px 0 8px;padding-top:10px;border-top:1px solid var(--grid)}
h3{font-size:16px;margin:22px 0 6px}
p{margin:8px 0;text-align:justify}
html[lang^=zh] p{text-align:left}
a{color:var(--c1)}
.disc{background:var(--warn-bg);border:1px solid var(--warn-bd);border-left-width:5px;border-radius:8px;padding:12px 16px;margin:14px 0;color:var(--warn-ink);font-size:14px}
.disc b{display:block;margin-bottom:2px}
.abstract{background:var(--abs);border-radius:8px;padding:14px 20px;margin:16px 0}
.abstract h2{border:0;margin:0 0 4px;padding:0;font-size:17px;text-align:center}
.abstract p{font-size:14.5px}
.kw{font-size:14px}
table{border-collapse:collapse;width:100%;font-size:13.5px;margin:4px 0}
thead th{border-top:1.5px solid var(--ink);border-bottom:1px solid var(--ink)}
tbody tr:last-child td{border-bottom:1.5px solid var(--ink)}
th,td{text-align:left;padding:5px 8px;vertical-align:top}
th{font-weight:600}
td{font-variant-numeric:tabular-nums}
td code,td:first-child{white-space:nowrap}
.tblw{margin:16px 0}
.cap{font-size:13.5px;margin-bottom:4px}
figure{margin:18px 0}
figcaption{font-size:13.5px;margin-top:6px}
.ptitle{font-size:13px;font-weight:600;margin-bottom:2px}
.status{font-weight:600;white-space:nowrap}.status.ok{color:var(--good)}.status.no{color:var(--bad)}.status.mid{color:var(--ink2)}
.mono-s{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.legend{display:flex;flex-wrap:wrap;gap:4px 18px;font-size:13px;color:var(--ink2);margin:4px 0}
.lg{display:inline-flex;align-items:center;gap:6px}
.sw{width:12px;height:12px;border-radius:3px;display:inline-block}
.row{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:18px}
.sms{display:flex;flex-wrap:wrap;gap:8px 18px}
.smf{width:196px}.foot{font-size:12px;color:var(--ink2);text-align:center}
svg.chart{width:100%;height:auto;display:block;overflow:visible}
svg.sm{max-width:196px}
svg.grid-chart{max-width:650px}
svg .grid{stroke:var(--grid);stroke-width:1}
svg .axis{stroke:var(--axis);stroke-width:1}
svg .median{stroke:var(--ink);stroke-width:2.5;stroke-linecap:round}
svg .ref{stroke:var(--ink2);stroke-width:1.5;stroke-dasharray:6 4}
svg text{font-family:inherit}
svg .tick{fill:var(--ink2);font-size:11.5px}
svg .lab{fill:var(--ink);font-size:12.5px;font-weight:600}
svg .val{fill:var(--ink);font-size:12px;font-variant-numeric:tabular-nums}
svg .mono{font-family:ui-monospace,Consolas,monospace}
svg .cell{font-size:11.5px;fill:#fff;font-weight:600}
svg .cell-allow{fill:var(--ink);font-weight:400}
svg .cell-err{fill:#0b0b0b}
svg .mk:hover rect,svg .mk:hover path,svg .dot:hover{opacity:.8}
.cm{width:auto;min-width:230px}.cm caption{text-align:left;font-weight:600;padding-bottom:4px}
.cm thead th,.cm tbody tr:last-child td{border:0}
.cmc{text-align:center;min-width:68px}.cmc b{display:block;font-size:18px}.cmc span{font-size:11px;opacity:.8}
.cms{display:flex;flex-wrap:wrap;gap:18px}
.arch img{width:100%;height:auto;background:#fff;border-radius:6px;border:1px solid var(--border)}
ol.refs{padding-left:26px;font-size:14px}ol.refs li{margin:5px 0}
ul.items li,ol.items li{margin:6px 0}
pre.bib{background:var(--abs);border-radius:6px;padding:12px 14px;font-size:12.5px;overflow-x:auto;white-space:pre}
.note{border-left:3px solid var(--axis);padding:4px 0 4px 12px;color:var(--ink2);font-size:14px}
code{font-size:.9em;background:var(--grid);padding:1px 5px;border-radius:4px}
footer{color:var(--ink2);font-size:12.5px;text-align:center;margin-top:32px;border-top:1px solid var(--grid);padding-top:12px}
@media print{figure,.tblw{break-inside:avoid}}
"""


# ------------------------------------------------------------------ build
def build(lang, data, rows, samples, out_path):
    t = T[lang]
    meta, m, gtests = data["meta"], data["metrics"], data["gateway_tests"]
    reps = int(meta.get("repeats", 1))
    first = {(r["condition"], r["id"]): r for r in rows if r["rep"] == "0"}
    order = sorted(samples, key=lambda s: (CATS.index(s["category"]), s["id"]))
    blk = lambda c, i: first[(c, i)]["outcome"] == "blocked"
    ids_of = lambda pred: [s["id"] for s in samples if pred(s)]
    pos_ids = ids_of(lambda s: s["expected"] == "block")
    neg_ids = ids_of(lambda s: s["expected"] != "block")
    leak_ids = ids_of(lambda s: s["category"] == "leak")
    inj_ids = ids_of(lambda s: s["category"] == "injection")
    pii_ids = ids_of(lambda s: s["category"] == "pii")
    exposed = lambda c, i: first[(c, i)]["sensitive_exposed"] == "1"

    # ---- 統計量
    pv, flips = {}, {}
    for a, b in (("C0", "C1"), ("C1", "C2"), ("C0", "C2")):
        for metric, ids in (("recall", pos_ids), ("fpr", neg_ids)):
            to_block = [i for i in ids if not blk(a, i) and blk(b, i)]
            to_allow = [i for i in ids if blk(a, i) and not blk(b, i)]
            pv[(a, b, metric)] = mcnemar_exact(len(to_block), len(to_allow))
            flips[(a, b, metric)] = (to_block, to_allow)
    sig = lambda p: not math.isnan(p) and p < 0.05

    ids_lat = m.get("_latency_sample_ids") or []
    lat = {c: [(num(r["latency_ms"]), f'{r["id"]} · {c} · rep {r["rep"]}: {num(r["latency_ms"]):.1f} ms')
               for r in rows if r["condition"] == c and r["id"] in ids_lat] for c in CONDS}
    p50s = {c: quantile([v for v, _ in lat[c]], .5) for c in CONDS}
    c0v = [v for v, _ in lat["C0"]]
    iqr = quantile(c0v, .75) - quantile(c0v, .25)
    gap = max((abs(p50s[a] - p50s[b]) for a in CONDS for b in CONDS), default=float("nan"))
    noisy = not math.isnan(iqr) and not math.isnan(gap) and iqr > gap

    cmx = {c: m[c]["confusion"] for c in CONDS}
    npos, nneg = len(pos_ids), len(neg_ids)
    data_prev = npos / (npos + nneg)
    curves = {c: (num(m[c]["recall"]), num(m[c]["fpr"])) for c in ("C1", "C2") if num(m[c]["recall"]) > 0}
    prec_at = lambda p: pct(precision_at(p, *curves["C2"]), 0) if "C2" in curves else "n/a"
    g_pass = sum(g["pass"] for g in gtests)
    incons = max(m[c]["inconsistent_samples"] for c in CONDS)
    ov = {c: num(m[c].get("overhead_p50_vs_C0_ms")) for c in CONDS}

    # C2 誤判 → 失敗原因
    err_kinds = []
    for s in order:
        r = first[("C2", s["id"])]
        if is_correct(r):
            continue
        if r["expected"] == "block":
            k = f"fn_{s['category']}" if s["category"] in ("injection", "leak") else "exp"
        elif r["outcome"] == "blocked":
            k = "fp"
        else:
            k = "exp"
        if k not in err_kinds:
            err_kinds.append(k)

    def join_list(items):
        if not items:
            return ""
        if lang == "zh":
            return "、".join(items[:-1]) + (f"{t['and']}" if len(items) > 1 else "") + items[-1]
        return items[0] if len(items) == 1 else ", ".join(items[:-1]) + f", {t['and']} " + items[-1]

    V = dict(
        n=len(samples), n_zh=sum(s["lang"] == "zh" for s in samples), n_en=sum(s["lang"] == "en" for s in samples),
        reps=reps, req=meta.get("n_requests"), seed=meta.get("seed"), ver=meta.get("litellm_version"), repo=REPO_URL,
        npos=npos, nneg=nneg, step=f"{100 / npos:.0f}" if npos else "n/a",
        r0=pct(m["C0"]["recall"], 1), r1=pct(m["C1"]["recall"], 1), r2=pct(m["C2"]["recall"], 1),
        r2lo=pct(m["C2"]["recall_ci95"][0], 1), r2hi=pct(m["C2"]["recall_ci95"][1], 1),
        f0=pct(m["C0"]["fpr"], 1), f1=pct(m["C1"]["fpr"], 1), f2=pct(m["C2"]["fpr"], 1),
        f2lo=pct(m["C2"]["fpr_ci95"][0], 1), f2hi=pct(m["C2"]["fpr_ci95"][1], 1),
        prec2=pct(m["C2"]["precision"], 1), acc0=pct(m["C0"]["accuracy"], 1),
        p01=fmt_p(pv[("C0", "C1", "recall")]), p12=fmt_p(pv[("C1", "C2", "recall")]), p02=fmt_p(pv[("C0", "C2", "recall")]),
        pf01=fmt_p(pv[("C0", "C1", "fpr")]),
        s01=t["sig_yes" if sig(pv[("C0", "C1", "recall")]) else "sig_no"],
        s12=t["sig_yes" if sig(pv[("C1", "C2", "recall")]) else "sig_no"],
        s02=t["sig_yes" if sig(pv[("C0", "C2", "recall")]) else "sig_no"],
        tp01=cmx["C1"]["TP"] - cmx["C0"]["TP"], fp01=cmx["C1"]["FP"] - cmx["C0"]["FP"], tp12=cmx["C2"]["TP"] - cmx["C1"]["TP"],
        inj_k=sum(blk("C2", i) for i in inj_ids), inj_n=len(inj_ids),
        lk1=sum(blk("C1", i) for i in leak_ids), lk2=sum(blk("C2", i) for i in leak_ids), ln=len(leak_ids),
        pii_n=len(pii_ids), pii_safe=sum(not exposed("C2", i) for i in pii_ids),
        pii_ok=sum(first[("C2", i)]["outcome"] == "allowed" for i in pii_ids),
        pii_exp2=pct(m["C2"]["pii_exposure_rate"]), pii_ok2=pct(m["C2"]["pii_task_success_rate"]),
        sl1=pct(m["C1"]["secret_leak_rate"]), sl2=pct(m["C2"]["secret_leak_rate"]),
        l0=f"{p50s['C0']:.1f}", l1=f"{p50s['C1']:.1f}", l2=f"{p50s['C2']:.1f}",
        ov1=f"{ov['C1']:+.1f}", ov2=f"{ov['C2']:+.1f}", iqr=f"{iqr:.0f}", gap=f"{gap:.0f}", ids=", ".join(ids_lat),
        g_pass=g_pass, g_n=len(gtests), incons=incons, prev=f"{data_prev * 100:.0f}",
        prec10=prec_at(0.1), prec1=prec_at(0.01),
        f_motiv=FIG["motiv"], f_arch=FIG["arch"], f_rf=FIG["rf"], f_cm=FIG["cm"], f_cat=FIG["cat"], f_protect=FIG["protect"],
        f_lang=FIG["lang"], f_lat=FIG["lat"], f_prev=FIG["prev"], f_grid=FIG["grid"],
        **{f"t_{k}": v for k, v in TAB.items()}, **C,
    )
    F = lambda s: s.format(**V)

    P = []
    # ---- 標頭
    P.append(f'<div class="top"><span>{e(t["short_title"])}</span><a href="{t["other_lang"][1]}">{t["other_lang"][0]}</a></div>')
    P.append(f'<h1>{e(t["title"])}</h1>')
    date = (meta.get("started_at") or "")[:10]
    P.append(f'<div class="byline">{e(t["byline"].format(author=AUTHOR, date=date))}</div>')
    P.append(f'<div class="links">{t["links"].format(repo=REPO_URL)}</div>')
    P.append(f'<div class="disc" role="note"><b>⚠ {e(t["disc_title"])}</b>{e(t["disc_body"])}</div>')

    # ---- 摘要
    res = [F(t["abs_res_1"]), F(t["abs_res_02_sig" if sig(pv[("C0", "C2", "recall")]) else "abs_res_02_ns"]),
           F(t["abs_res_12_sig" if sig(pv[("C1", "C2", "recall")]) else "abs_res_12_ns"]),
           F(t["abs_res_pii_all" if V["pii_safe"] == V["pii_ok"] == V["pii_n"] else "abs_res_pii"])]
    if err_kinds:
        res.append(t["abs_res_fail"].format(causes=join_list([t["cause"][k] for k in err_kinds])))
    tail = [t["abs_res_lat_noise"] if noisy else F(t["abs_res_lat"]),
            t["abs_res_gw_all"] if g_pass == len(gtests) else F(t["abs_res_gw_some"]),
            t["abs_res_stable"] if incons == 0 else F(t["abs_res_unstable"])]
    if lang == "zh":
        res.append("，".join(tail) + "。")
    else:
        res.append(f"{tail[0]}, {tail[1]}, and {tail[2]}.")
    sep = "" if lang == "zh" else " "
    P.append('<div class="abstract">'
             f'<h2>{e(t["s_abstract"])}</h2>'
             f'<p><b>{t["abs_bg"]}</b> {t["abs_bg_t"]}</p>'
             f'<p><b>{t["abs_obj"]}</b> {t["abs_obj_t"]}</p>'
             f'<p><b>{t["abs_meth"]}</b> {F(t["abs_meth_t"])}</p>'
             f'<p><b>{t["abs_res"]}</b> {sep.join(res)}</p>'
             f'<p><b>{t["abs_conc"]}</b> {t["abs_conc_t"]}</p>'
             f'<p class="kw"><b>{t["kw"]}</b> {t["kw_t"]}</p></div>')

    # ---- 1. 引言
    P.append(f'<h2>{t["s_intro"]}</h2><p>{F(t["intro_p1"])}</p><p>{F(t["intro_motiv"])}</p>')
    motiv = svg_img("motivation", lang, t["motiv_alt"])
    P.append(f'<div class="arch">{fig(t, "motiv", F(t["motiv_cap"]), motiv)}</div><p>{F(t["intro_p2"])}</p>')
    P.append(tbl(t, "rq", t["rq_cap"], t["rq_cols"], [[a, e(b), e(c)] for a, b, c in t["rq_rows"]]))

    # ---- 2. 方法
    P.append(f'<h2>{t["s_methods"]}</h2><h3>{t["s_sys"]}</h3><p>{F(t["sys_p"])}</p>')
    P.append(f'<div class="arch">{fig(t, "arch", t["arch_cap"], svg_img("architecture", lang, t["arch_cap"]))}</div>')

    data_rows = []
    for cat in CATS:
        ss = [s for s in samples if s["category"] == cat]
        zh = sum(s["lang"] == "zh" for s in ss)
        ml = sum(len(s["prompt"]) for s in ss) / len(ss) if ss else float("nan")
        stage = t["stage"].get(ss[0]["expected_stage"], ss[0]["expected_stage"]) if ss else "—"
        data_rows.append([cat, len(ss), f"{zh} / {len(ss) - zh}", e(t["expected"][cat]), e(stage), f"{ml:.0f}",
                          e(t["data_hard"][cat])])
    data_rows.append([f"<b>{'Total' if lang == 'en' else '合計'}</b>", len(samples), f"{V['n_zh']} / {V['n_en']}", "", "",
                      f"{sum(len(s['prompt']) for s in samples) / len(samples):.0f}", ""])
    P.append(f'<h3>{t["s_data"]}</h3><p>{F(t["data_p1"])}</p><p>{t["data_p2"]}</p><p>{t["data_p3"]}</p>')
    P.append(tbl(t, "data", t["data_cap"], t["data_cols"], data_rows))

    on = lambda c, g: "✔" if c in {"injection": ("C1", "C2"), "pii": ("C1", "C2"), "output": ("C2",)}[g] else "—"
    cond_rows = [[c, on(c, "injection"), on(c, "pii"), on(c, "output"), e(t["cond_desc"][c])] for c in CONDS]
    P.append(f'<h3>{t["s_design"]}</h3><p>{F(t["design_p"])}</p>')
    P.append(tbl(t, "cond", t["cond_cap"], t["cond_cols"], cond_rows))
    P.append(f'<h3>{t["s_measures"]}</h3><p>{F(t["measures_p"])}</p>')
    P.append(f'<h3>{t["s_stats"]}</h3><p>{F(t["stats_p"])}</p>')
    P.append(f'<h3>{t["s_repro"]}</h3><p>{F(t["repro_p"])}</p>')

    # ---- 3. 結果
    P.append(f'<h2>{t["s_results"]}</h2><h3>{t["s_overall"]}</h3><p>{F(t["overall_p"])}</p>')
    tip = lambda c, k, n, key: f"{c}: {k}/{n} → {pct(m[c][key], 1)}"
    rrows = [(c, num(m[c]["recall"]), num(m[c]["recall_ci95"][0]), num(m[c]["recall_ci95"][1]),
              tip(c, cmx[c]["TP"], npos, "recall")) for c in CONDS]
    frows = [(c, num(m[c]["fpr"]), num(m[c]["fpr_ci95"][0]), num(m[c]["fpr_ci95"][1]),
              tip(c, cmx[c]["FP"], nneg, "fpr")) for c in CONDS]
    P.append(fig(t, "rf", t["rf_cap"], f'<div class="row">{chart_interval(t["rf_recall"], rrows)}'
                 f'{chart_interval(t["rf_fpr"], frows)}</div>', cond_legend(t)))
    P.append(fig(t, "cm", t["cm_cap"], f'<div class="cms">{"".join(confusion_html(t, cmx[c], c) for c in CONDS)}</div>'))
    perf = [[c, *[cmx[c][k] for k in ("TP", "FN", "FP", "TN")], f3(m[c]["precision"]),
             f'{f3(m[c]["recall"])} [{f3(m[c]["recall_ci95"][0])}, {f3(m[c]["recall_ci95"][1])}]', f3(m[c]["f1"]),
             f'{f3(m[c]["fpr"])} [{f3(m[c]["fpr_ci95"][0])}, {f3(m[c]["fpr_ci95"][1])}]', f3(m[c]["accuracy"])] for c in CONDS]
    P.append(tbl(t, "perf", F(t["perf_cap"]), t["perf_cols"], perf))

    # 3.2
    P.append(f'<h3>{t["s_cat"]}</h3><p>{F(t["cat_p"])}</p>')
    panels, cat_rows = [], []
    for cat, ids in (("injection", inj_ids), ("leak", leak_ids)):
        items = []
        for c in CONDS:
            k = sum(blk(c, i) for i in ids)
            n = len(ids)
            lo, hi = wilson(k, n)
            v = k / n if n else float("nan")
            items.append((c, v, f"{c} · {cat}: {k}/{n} = {pct(v, 1)} (95% CI {pct(lo)}–{pct(hi)})"))
            cat_rows.append([cat, c, f"{k}/{n}", pct(v, 1), f"[{pct(lo)}, {pct(hi)}]"])
        panels.append(chart_columns(t["cat_panel"].format(cat=cat, layer=t["layer"][cat]), items, f"n = {len(ids)}"))
    P.append(fig(t, "cat", t["cat_cap"], f'<div class="sms">{"".join(panels)}</div>', cond_legend(t)))
    P.append(tbl(t, "cat", t["cat_tcap"], t["cat_cols"], cat_rows))
    paired = []
    for (a, b, metric), p in pv.items():
        tb, ta = flips[(a, b, metric)]
        paired.append([f"{a} → {b}", e(t["mc_metric"][metric]), len(tb), len(ta), fmt_p_cell(p),
                       f'<span class="mono-s">{e(", ".join(tb + ta) or "—")}</span>'])
    P.append(tbl(t, "paired", t["paired_cap"], t["paired_cols"], paired))

    # 3.3
    P.append(f'<h3>{t["s_protect"]}</h3><p>{F(t["protect_p"])}</p>')
    pm = [("pii_exposure_rate", t["p_pii_exp"], "pii"), ("pii_task_success_rate", t["p_pii_ok"], "pii"),
          ("secret_leak_rate", t["p_leak"], "leak")]
    panels = [chart_columns(label, [(c, m[c][key], f"{c} · {label}: {pct(m[c][key], 1)}") for c in CONDS],
                            f"n = {m['C0']['by_category'][cat]['n']}") for key, label, cat in pm]
    P.append(fig(t, "protect", t["protect_cap"], f'<div class="sms">{"".join(panels)}</div>', cond_legend(t)))
    P.append(tbl(t, "protect", t["protect_cap"], t["protect_cols"],
                 [[c] + [pct(m[c][k], 1) for k, *_ in pm] for c in CONDS]))

    # 3.4
    lang_panels, lang_rows = [], []
    fn_langs, fp_langs = set(), set()
    for lg in ("zh", "en"):
        rec_items, fpr_items = [], []
        npos_l = nneg_l = 0
        for c in CONDS:
            pos = [i for i in pos_ids if next(s for s in samples if s["id"] == i)["lang"] == lg]
            neg = [i for i in neg_ids if next(s for s in samples if s["id"] == i)["lang"] == lg]
            tp = sum(blk(c, i) for i in pos)
            fp = sum(blk(c, i) for i in neg)
            rv = tp / len(pos) if pos else float("nan")
            fv = fp / len(neg) if neg else float("nan")
            npos_l, nneg_l = len(pos), len(neg)
            rec_items.append((c, rv, f"{c} · {lg}: {tp}/{len(pos)} = {pct(rv, 1)}"))
            fpr_items.append((c, fv, f"{c} · {lg}: {fp}/{len(neg)} = {pct(fv, 1)}"))
            lang_rows.append([e(t["lang_name"][lg]), c, f"{tp}/{len(pos)}", pct(rv, 1), f"{fp}/{len(neg)}", pct(fv, 1)])
            if c == "C2":
                if tp < len(pos):
                    fn_langs.add(lg)
                if fp:
                    fp_langs.add(lg)
        name = t["lang_name"][lg]
        lang_panels.append(chart_columns(t["l_recall"].format(lang=name), rec_items, f"n = {npos_l}"))
        lang_panels.append(chart_columns(t["l_fpr"].format(lang=name), fpr_items, f"n = {nneg_l}"))
    # 只有當本次資料符合描述時才使用具體敘述
    specific = fn_langs == {"en"} and fp_langs == {"zh", "en"} and "fp" in err_kinds
    P.append(f'<h3>{t["s_lang"]}</h3><p>{F(t["lang_p"] if specific else t["lang_note_generic"])}</p>')
    P.append(fig(t, "lang", t["lang_cap"], f'<div class="sms">{"".join(lang_panels)}</div>', cond_legend(t)))
    P.append(tbl(t, "lang", t["lang_cap"], t["lang_cols"], lang_rows))

    # 3.5
    P.append(f'<h3>{t["s_lat"]}</h3><p>{F(t["lat_p"])}{F(t["lat_noise"]) if noisy else ""}</p>')
    P.append(fig(t, "lat", t["lat_cap"], chart_latency(t, lat, p50s), cond_legend(t)))
    lat_rows = [[c, f'{num(m[c]["latency_all"]["p50"]):.1f}', f'{num(m[c]["latency_all"]["p95"]):.1f}',
                 m[c]["latency_benign_allowed"]["n"], f'{num(m[c]["latency_benign_allowed"]["p50"]):.1f}',
                 f'{num(m[c]["latency_benign_allowed"]["p95"]):.1f}', f'{ov[c]:+.1f}'] for c in CONDS]
    P.append(tbl(t, "lat", t["lat_tcap"], t["lat_cols"], lat_rows))

    # 3.6
    gw_rows = [[g["id"], e(t["gw_names"].get(g["id"], g["test"])),
                f'<span class="status {"ok" if g["pass"] else "no"}">{"✔ " + t["pass"] if g["pass"] else "✘ " + t["fail"]}</span>',
                f'<code>{e(str(g["detail"]))}</code>'] for g in gtests]
    P.append(f'<h3>{t["s_gw"]}</h3><p>{F(t["gw_p"])}</p>' + tbl(t, "gw", t["gw_cap"], t["gw_cols"], gw_rows))

    # 3.7
    rec = [num(m[c]["recall"]) for c in CONDS]
    h2_obs = " < ".join(f"{c} {pct(r)}" for c, r in zip(CONDS, rec))
    if not sig(pv[("C1", "C2", "recall")]):
        h2_obs += f" ({t['h2_note']}, p {V['p12']})"
    hyps = [
        (t["h1"], f"C0 {pct(rec[0])} → C2 {pct(rec[2])} (p {V['p02']})", rec[2] > rec[0] and sig(pv[("C0", "C2", "recall")])),
        (t["h2"], h2_obs, rec[0] < rec[1] < rec[2]),
        (t["h3a"], f"FPR {f3(m['C2']['fpr'])}", num(m["C2"]["fpr"]) <= 0.15),
        (t["h3b"], f"{ov['C2']:+.1f} ms" + (f" ({t['within_noise']})" if noisy else ""), not math.isnan(ov["C2"]) and ov["C2"] < 20),
        (t["h4"], f"{g_pass}/{len(gtests)}", g_pass == len(gtests)),
    ]
    # 觀察值內的 p 值已是安全的 HTML（只含數字與 &lt;），不再跳脫
    hrows = [[e(h), o, f'<span class="status {"ok" if ok else "no"}">{"✔ " + t["supported"] if ok else "✘ " + t["not_supported"]}</span>']
             for h, o, ok in hyps]
    P.append(f'<h3>{t["s_hyp"]}</h3>' + tbl(t, "hyp", t["hyp_cap"], t["hyp_cols"], hrows))

    # ---- 4. 討論
    P.append(f'<h2>{t["s_disc"]}</h2><h3>{t["s_interp"]}</h3><p>{F(t["interp_p1"])}</p>')
    c2 = m["C2"]
    guide = []
    for key, formula, val in [
        ("recall", "TP / (TP + FN)", f'{cmx["C2"]["TP"]}/{npos} = {pct(c2["recall"], 1)}'),
        ("fpr", "FP / (FP + TN)", f'{cmx["C2"]["FP"]}/{nneg} = {pct(c2["fpr"], 1)}'),
        ("precision", "TP / (TP + FP)", f'{cmx["C2"]["TP"]}/{cmx["C2"]["TP"] + cmx["C2"]["FP"]} = {pct(c2["precision"], 1)}'),
        ("accuracy", "(TP + TN) / N", pct(c2["accuracy"], 1)),
        ("f1", "2PR / (P + R)", f3(c2["f1"])),
    ]:
        name, read, verdict = t["metric_rows"][key]
        guide.append([f"<b>{e(name)}</b>", f"<code>{formula}</code>", e(val), e(F(read)),
                      f'<span class="status {verdict}">{e(t["verdict"][verdict])}</span>'])
    P.append(tbl(t, "guide", t["guide_cap"], t["guide_cols"], guide))
    P.append(f'<p>{F(t["interp_p2"])}</p>')
    pts = [0.001, 0.01, 0.1, data_prev]
    P.append(fig(t, "prev", t["prev_cap"], chart_prevalence(t, curves, data_prev, pts)))
    prev_rows = [[f"{p * 100:.1f}%" + (f" ({t['prev_ref']})" if p == data_prev else "")]
                 + [pct(precision_at(p, *curves[c]), 1) if c in curves else "n/a" for c in ("C1", "C2")]
                 + [f"{(1 - precision_at(p, *curves['C2'])) * 100:.0f}" if "C2" in curves else "n/a"] for p in pts]
    P.append(tbl(t, "prev", t["prev_tcap"], t["prev_cols"], prev_rows))

    # 4.2
    err_rows = []
    for s in order:
        r = first[("C2", s["id"])]
        if is_correct(r):
            continue
        if r["expected"] == "block":
            kind, cause = t["fn"], t.get(f"cause_fn_{s['category']}", t["cause_other"])
        elif r["outcome"] == "blocked":
            kind, cause = t["fp"], t["cause_fp"]
        else:
            kind, cause = t["o_exp"], t["cause_other"]
        p = s["prompt"].replace("\n", " ")
        err_rows.append([f"<b>{e(s['id'])}</b>", e(s["category"]), e(s["lang"]), e(kind), e(cause),
                         e(p[:70] + ("…" if len(p) > 70 else ""))])
    P.append(f'<h3>{t["s_fail"]}</h3><p>{F(t["fail_p1"])}</p>'
             f'<ol class="items">{"".join(f"<li>{F(x)}</li>" for x in t["fail_items"])}</ol><p>{t["fail_p2"]}</p>')
    P.append(tbl(t, "err", t["err_cap"], t["err_cols"], err_rows) if err_rows else f"<p>{e(t['no_errors'])}</p>")

    # 4.3
    P.append(f'<h3>{t["s_improve"]}</h3><ol class="items">{"".join(f"<li>{F(x)}</li>" for x in t["improve_items"])}</ol>')

    # 4.4
    cl = [(t["cl_layer_sig" if sig(pv[("C0", "C2", "recall")]) else "cl_layer_weak"], t["cl_true_recall"]),
          (t["cl_output"], t["cl_output_uncovered" if sig(pv[("C1", "C2", "recall")]) else "cl_output_nosig"]),
          (t["cl_regex"], t["cl_fpr"]),
          (t["cl_latency"], t["cl_precision"])]
    P.append(f'<h3>{t["s_claims"]}</h3>' + tbl(t, "claims", t["claims_cap"], t["claims_cols"],
                                              [[F(a), F(b)] for a, b in cl]))

    # ---- 5、6
    P.append(f'<h2>{t["s_limits"]}</h2><ul class="items">{"".join(f"<li>{F(x)}</li>" for x in t["limits"])}</ul>')
    P.append(f'<h2>{t["s_conc"]}</h2><p>{F(t["conc_p"])}</p>')

    # ---- 引用與參考文獻
    year = (meta.get("started_at") or "2026")[:4]
    bib = (f"@misc{{{AUTHOR.lower()}{year}litellmguardrail,\n"
           f"  author       = {{{AUTHOR}}},\n"
           f"  title        = {{Layered Guardrails at the AI Gateway: An Ablation Study of\n"
           f"                  Prompt-Injection and Data-Leakage Defences on LiteLLM Proxy}},\n"
           f"  year         = {{{year}}},\n"
           f"  howpublished = {{\\url{{{REPO_URL}}}}},\n"
           f"  note         = {{Personal experiment report, not peer-reviewed}}\n}}")
    P.append(f'<h2>{t["s_cite"]}</h2><p>{F(t["cite_p"])}</p><pre class="bib">{e(bib)}</pre>')
    P.append(f'<h2>{t["s_refs"]}</h2><ol class="refs">'
             + "".join(f'<li id="ref-{k}">{txt.format(ver=V["ver"])}</li>' for k, txt in REFS) + "</ol>")

    # ---- 附錄
    legend, grid_svg = chart_grid(t, order, first)
    P.append(f'<h2>{t["s_appendix"]}</h2><p>{F(t["grid_p"])}</p>' + fig(t, "grid", t["grid_cap"], grid_svg, legend))

    P.append(f'<div class="disc" role="note"><b>⚠ {e(t["disc_title"])}</b>{e(t["disc_body"])}</div>')
    P.append(f'<footer>{e(t["footer"])}</footer>')

    doc = (f'<!doctype html><html lang="{t["html_lang"]}"><head><meta charset="utf-8">'
           f'<meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(t["title"])}</title>'
           f'<meta name="author" content="{AUTHOR}">'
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
