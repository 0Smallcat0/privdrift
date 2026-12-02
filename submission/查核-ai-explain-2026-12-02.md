# 查核：AI explain 段落（2026-12-02）

查核者：獨立 verifier 子代理（只讀），對照 `evidence/2026-12-02-explain/` 的實跑輸出、`notes/explain-api-usage.csv`、`privdrift/explain.py`、`privdrift/cli.py`、`tests/test_explain.py`。
範圍：`submission/devpost-text.md` 新增的 AI 段落、建置條目、成就條目、Built with、7 列出處、"Not claimed" 行；README 的 AI 章節；`submission/video-plan.md` 第 7 場。

## 結果：數字全部對得上

| 主張 | 判定 | 依據 |
|---|---|---|
| Haiku 13 of 13 verified、17 次呼叫、US$0.016 | 對 | Haiku JSON `meta`：verified 13、rejected 0、calls 17、cost_usd 0.016184；CSV 第 21-37 列合計 0.016184 |
| Haiku + Sonnet 合計 US$0.22；「under two cents」 | 對 | Sonnet CSV 第 38-54 列合計 0.202118；兩者合計 0.218302 |
| 17 次提案退回 4 次（3 次 secpolcompile 類、1 次對不上策略），之後每項都修成 | 對 | Haiku JSON 的 attempts：3 次 "secpolcompile would refuse it"、1 次 "the edit does not apply"；13 項最後一次都是 verified |
| HPET 的修法另外清掉 root 登入那條升權 | 對 | `vsigd_t mem_phys` 那列：`move_to_new_type` → `vsigd_init_t`，`also_removes` 列出 `user_root_t` 的 reach |
| Sonnet 12 of 13、US$0.20 | 對 | Sonnet `meta` |
| 模型只看結構化欄位、不看原始碼 | 對 | `facts()` 只送 kind、type、item、tier、detail、phases 和 `file:line` 指標 |
| JSON schema 結構化輸出、本機再驗一次、不合格的丟掉 | 對 | `anthropic_backend`／`openai_backend` 的 schema 欄位；`validate()`；schema 丟棄測試 |
| 沒有 key 改用離線文字、退出碼不變；錄製檔不用 key、不連網就能重播 | 對 | `cli._explain` 的提示行；`test_missing_key_...` 和 `test_recorded_run_...` 兩個測試 |
| 測試數 | 對 | 原有 65 個加上新的測試檔（查核當時 25 個） |
| 影片各場時間相加 2:50，低於 2:55 | 對 | 各場時間連續，0:00 到 2:50 |

## 查核提出的問題與處理

| # | 問題 | 分類 | 處理 |
|---|---|---|---|
| 1 | `_md` 只跳脫 `<` 和 `\|`，模型文字裡的 Markdown 連結和圖片在 PR 留言會變成可點的連結或圖片 | 要改（程式） | `_md` 另外跳脫 `[`、`]`；測試 `test_model_text_cannot_inject_markup` 加了連結和圖片案例；README 註明「no HTML, links or images」 |
| 2 | HTTP 200 回非 JSON 時，`_post` 拋出 JSONDecodeError，退出碼從 1 變成 2 | 要改（程式） | `_post` 把讀不懂的回覆轉成 BackendError；`explain()` 把模型路徑上的任何錯誤都接住；新測試 `test_unreadable_model_reply_keeps_the_gate_exit_code` 確認退出碼仍是 1 |
| 3 | 名稱或路徑裡的 `</change>` 能在提示中關掉資料標籤 | 要改（強化） | 新增 `_quoted()`，把 JSON 裡的 `<` 全部轉成 `\u003c`；新測試 `test_names_cannot_close_the_data_tags` |
| 4 | Devpost 寫「compiles the result with secpolcompile」，沒說要有 SDP | 要改（措辭） | 改成「(as in every run reported here)」；實跑的 `checked_by` 確實包含 secpolcompile |
| 5 | 3 次退回是 privdrift 自己的 gain_priv 檢查預判，不是真的跑了 secpolcompile | 要改（措辭） | 改成「its check showed `secpolcompile` would refuse the policy」，出處表也一起改 |
| 6 | 「It does not decide what is shown」範圍太大，說明文字其實是模型寫的 | 要改（措辭） | Devpost 和 README 都改成「which fix is shown」 |
| 7 | OpenAI 相容後端只用 mock 測過；README 的 `qwen3:8b` 範例沒實跑過 | 部分要改 | 範例改成 `--model <model name>`；功能本身保留（程式支援，請求格式有測試）；沒實跑這件事記在出處表的 "Not claimed" 行 |
| 8 | 影片疊字寫「13 of 13」，畫面上 `--match` 的結果卻是「1 of 1」 | 要改 | 疊字改成「Whole branch: 13 of 13 fixes verified · US$0.016」；旁白縮短到 34 字 |
| 9 | Devpost 沒提 Sonnet 12 of 13；CSV 裡還有一次較早的 Haiku 試跑 | 故意的 | 對外只寫最強的真實部分；那次試跑用的是舊的單一 edit 設計，現在報的是最終設計。README 和出處表都有 Sonnet 數字，總花費 US$0.2347 寫在 `notes/ai-explain-status.md` |
| 10 | 測試數有一個要靠 SDP（`test_secpolcompile_checks_the_patched_policy`），沒有 SDP 時會跳過 | 無所謂 | 出處表寫明「with the SDP present」 |

修正後全套測試：92 passed（`py -3.12 -m pytest -q`，2026-12-02）。
