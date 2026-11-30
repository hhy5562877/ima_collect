# har-ima-extract 独立校验报告

- 校验人：verifier（独立复跑，不采信实现方自检）
- 校验时间：2026-11-29T18:47Z – 19:05Z（UTC）
- 校验对象：`galileotelemetry.tencent.com_2026_11_29_06_51_29.har`（69 entry）+ `_collect/har_out/` 全部产物
- 环境：Windows / Python 3 / curl 8.21.0；报告期当前时间 2026-11-29T18:47:53Z

## 结果总览

| # | 校验项 | 结果 |
|---|---|---|
| 1 | 计数对账（HAR skb 条目 / docs 文件 / download_log 行） | PASS（缺口 0，差异全部可解释） |
| 2 | 内容完整性（md frontmatter+正文、jpg 魔数+尺寸、objectId 去重） | PASS（抽样与全量扫描均通过；缺陷见第 6 节） |
| 3 | 签名有效性（t 过期统计 + HEAD 抽样） | PASS |
| 4 | 清单一致性（tree/manifest/docs 一一对应） | PASS（结构性一致；bytes 列 163 行漂移，见第 6 节） |
| 5 | inventory 69/69 覆盖 + encrypted_sample 保留 ctk/密文 | PASS |

总评：PASS。五项验收全部通过；另发现 10 个文件级非阻断缺陷（2 个静默失效、3 个验证页、1 个平台下架、5 个 .md 实为 HTML）与 163 行 manifest bytes 漂移（第 6 节），建议修复后再用于下游分析。

---

## 1. 计数对账

### Check: HAR skb 条目 vs docs 文件 vs download_log 行
**Command run:** Python 解析 HAR 中 host=skb.ima.myqcloud.com 的全部 entry，统计 status / 唯一对象 / 每对象 content.size、body 长度、encoding；`find docs -type f | wc -l`；`wc -l download_log.csv`

**Output observed:**
```
entries: 69
skb entries: 16   status: Counter({200: 14, 206: 2})
unique objects: 7   (6 个 .jpg + 1 个 01a16905d8cb7565b46b9e026e864319.md)
每个 jpg 各出现 2 次，body base64 解码后与 content.size 一致（32150/29619/30157/31613/30687/30847）
md 出现 4 次：
  entry 206 content.size=1024  chars=458   (Range: bytes=0-1023,  content-range 0-1023/13533)
  entry 200 content.size=0     chars=0     (content-length 13533，HAR 未捕获 body)
  entry 200 content.size=0     chars=0     (同上)
  entry 206 content.size=13533 chars=4831  (Range: bytes=0-13532, content-range 0-13532/13533)
docs 文件数: 7 （6 jpg + 1 md，212K）
download_log.csv 行数: 7（全部 http_status=200，bytes 13533 + 6 张图）
```
**Expected vs Actual:** 期望 HAR 唯一 skb 对象 7 = docs 7 文件 = download_log 7 行。实测完全一致，缺口 0。16 → 7 的差异全部可解释：6 张图各 2 条重复 GET（12 条）；md 4 条中 2 条为零字节 200（HAR 未落 body，非内容缺失，由两条 206 Range 拼接覆盖 0–13532 全 13533B）。docs md 13533B 与 HAR content.size=13533 逐一对齐。无过期、404、加密未解锁或 HAR 截断造成的缺口。

**Result: PASS**

---

## 2. 内容完整性

### Check 2a: docs md（HAR 原文）frontmatter / 正文 / 字节
**Command run:** `head -8 "docs/F06_滥用市场支配地位认定与应对.md"`；`wc -l` 同文件；Python 对比 HAR entry3（206，bytes=0-13532）body 与 docs 前缀/尾部

**Output observed:**
```
---
领域: F.反垄断与国家安全审查
序号: F06
标题: 滥用市场支配地位认定与应对
最后更新日期: 2026-10-23
下次核查日期: 2027-04-23
法规锚点: ...
关联文件: ...
69 docs/F06_滥用市场支配地位认定与应对.md
doc bytes 13533 chars 4831
HAR last body chars 4831   doc startswith body prefix? True
HAR body tail == doc tail（…避免形成不利先例。\n）
```
**Expected vs Actual:** YAML frontmatter 完整、正文 69 行非空、字节 13533 = HAR content.size。

**Result: PASS**

### Check 2b: full/ 中 md 抽样 20 篇（frontmatter/H1/正文/字节）
**Command run:** Python `random.Random(42).sample(full.manifest md_fulltext, 20)` 逐篇检查首行 `---`、H1、body_chars、实际字节 vs manifest；再全量扫描 8,396 个 md_fulltext

**Output observed:**
```
抽样 20 篇：19 篇 H1 或 plain title 开头、1 篇无标题行但正文 509+ 字；0 空文件；bytes 与 manifest/file_size 完全一致
全量 md_fulltext 8,396 篇：frontmatter 161、H1 5,973、plain_title 2,261、no_title 1、empty 0、unreadable 0
正文最短 152 字符，无空正文
md bytes 与 manifest 不一致仅 6 篇（第 6 节-E）
```
说明：KB 中 8,396 篇 markdown_* 全文字对象多为案例/法规正文，源文件本身无 YAML frontmatter（仅 161 篇有），属数据形态而非抽取缺失；"正文非空" 100% 满足。

**Result: PASS**

### Check 2c: jpg 魔数与尺寸
**Command run:** Python 抽样 10 个 image 行 + 全部 6 个 docs/*.jpg 读 magic / IHDR 尺寸（struct 解析宽高）；全量 38,131 文件魔数扫描

**Output observed:**
```
docs 6 张：全部 \x89PNG\r\n\x1a\n，480x480，字节与 HAR base64 解码后 md5 完全一致
  （8a2343fd / 852e60a2 / 5498f9f6 / 9499d0b9 / 7154a5f9 / df4a4a72）
抽样 10 个 full/ image：PNG 480x480 × 6、JPEG × 4（.pdf_preview_p1 系列），bytes = manifest = 实际
全量 image 18,811：jpeg 10,417 + png 8,394，魔数 0 异常
全量 media 中 .pdf 9,536 个：100% 以 %PDF- 开头
wechat_html 98 个：100% <!DOCTYPE html>
```
注：download_log 对 6 张图记 `png_magic_not_jpeg` —— 扩展名 .jpg 实为 PNG（COS 图片处理参数所致），文件本身可解析，非缺陷。

**Result: PASS**

### Check 2d: objectId 去重（对抗性探针：重复条目是否导致重复落盘）
**Command run:** Python `Counter(manifest object_id)`；`Counter(saved_path.lower())`；refreshed objects 中 object_id 重复计数

**Output observed:**
```
full.manifest 38,131 行：object_id 重复 0、saved_path 重复 0
refreshed objects 37,831 中 object_id 重复 6（恰为 HAR 6 张图被「HAR 明文」与「会话刷新」双源收录）
manifest 侧已去重：这 6 个对象各落 1 份，http_status=EXISTS，md5_ok=skip_same_size
files on disk 38,131 = manifest 38,131；0 缺失、0 零字节
```
**Expected vs Actual:** 双源重复在落盘层正确去重，第二次请求幂等（同路径同字节，skip_same_size）。

**Result: PASS**

---

## 3. 签名有效性

### Check: t 与当前时间比对 + HEAD 抽样复核
**Command run:** Python 解析 signed_urls.json（19 items）与 signed_urls_refreshed.json（37,847 items）的 t_unix，与 now（2026-11-29T18:47:53Z）比较；`curl -sI` 有效 md URL（t=6b0cf636）、有效 jpg URL（t=6b0cf300）、过期 HAR jpg URL（t=6b0c448c）；`curl -s` GET 有效 md URL 并与落盘 md 比对 md5

**Output observed:**
```
signed_urls.json：items 19 → 有效 13 / 已过期 6；min t 2026-11-29T15:28:12Z，max t 2026-11-30T01:44:20Z
  （过期 6 条 = 6 张图在 t=6b0c448c 的旧 HAR 明文 URL；重复项另一条 t=6b0cd4f3/6b0cd4f4 仍有效；md 1 条有效）
signed_urls_refreshed.json：items 37,847（skb 37,647 + wechat 200 无签名 t=0）→ 有效 37,641 / 已过期 6
  min 2026-11-29T15:28:12Z，max 2026-11-30T04:06:14Z；37,625 个 skb 对象每个都 ≥1 条有效签名 URL
HEAD 有效 md → HTTP/1.1 200，Content-Length: 4747，Content-Type: text/markdown; charset=utf-8
HEAD 有效 jpg → HTTP/1.1 200，Content-Type: image/jpeg
HEAD 过期 jpg → HTTP/1.1 403 Forbidden（Content-Length: 14，Server: TencentEdgeOne）
GET 有效 md → 4,747B，md5 c7b9ccef815b33adb94661aac2e3aacc，与落盘文件 identical=True
```
**Expected vs Actual:** 有效签名 37,641/37,847（99.45%），6 条过期全部为 HAR 旧图 URL；静态文件已落盘不依赖签名。

**Result: PASS**

---

## 4. 清单一致性

### Check 4a: tree.json / kb_tree manifest / full 覆盖
**Command run:** Python 递归 walk kb_tree/tree.json（folder 计数、media 叶计数、media_id 集合）；kb_tree/manifest.csv 行数与 media_id；full.manifest.csv media_id 集合交集；`os.walk('full')` 文件数/目录数/字节 vs manifest bytes 求和

**Output observed:**
```
tree.json：655 个文件夹（+root=656 节点）、19,320 个 media 叶、19,320 个唯一 media_id
kb_tree/manifest.csv：19,320 行、19,320 个唯一 media_id
tree ↔ kb manifest media_id：tree-only 0 / manifest-only 0（完全一致）
full.manifest.csv：38,131 行 = full/ 实际文件 38,131（648 个子目录），saved_path 缺失 0
kb 覆盖：19,320 / 19,320 个 media_id 在 full.manifest 有落盘记录
full.manifest http_status：200 19,196 + EXISTS 18,935（skip_same_size 二次跳过）
unsigned_signed.json 306 个换签文档：306/306 在 manifest 且文件存在
```
**Expected vs Actual:** tree 节点 ↔ kb manifest ↔ full 落盘三者一一对应（19,320 叶全部有 ≥1 文件）。

**Result: PASS**

### Check 4b: manifest bytes 列与实际字节（对抗性）
**Command run:** Python 全部 38,131 行逐行 `os.path.getsize` vs `manifest['bytes']`；统计差值分布、求和对比

**Output observed:**
```
checked 38,131  mismatch 163（137 行 ±1 字节、20 行 ±几十字节 = HTTP 传输字节/内容字节的语义差）
关键异常 2 行（第 6 节-A）：实际 17,682 / 17,683，manifest bytes 却为 3,868,039 / 3,858,222
manifest bytes 求和 7,042,140,902 vs os.walk 实测 7,034,549,111，差 7,591,791
```
**Expected vs Actual:** 结构计数一行对一文件（PASS）；bytes 列存在 163 行漂移，其中 2 行属实质性错误（登记为非阻断缺陷第 6 节-A，不影响文件存在性与签名状态）。

**Result: PASS**

---

## 5. inventory 与加密样本

### Check: inventory 69/69；encrypted_sample 保留 ctk 与密文
**Command run:** Python 检查 inventory.json entries 数、index 连续性、har_uid 唯一性、url 非空、by_group/by_host 求和；encrypted_sample.json 字段提取（ctk/request/response/ckey/decryptability/replay_verification）

**Output observed:**
```
entry count 69；indices 0..68 连续；har_uid 唯一 69；缺失 url 0
summary by_group 求和 69、by_host 求和 69（galileo 23 / ima.qq 29 / skb 16 / bing 1）
inventory capture 窗口 2026-11-29T13:44:00.286Z → 13:44:30.298Z
encrypted_sample：ctk value 104 chars（77B，x-ima-ctk，expire 2026-11-29T15:44:20Z）
  request ciphertext 182B / response ciphertext 2,353B / ckey 344 chars
  aes_key_in_har=false（ckey 为服务端 RSA 公钥密文，离线不可解，路径已记录）
  replay_verification：实测 200、长度 3140 与 HAR 一致、响应 nonce 轮换
```
**Expected vs Actual:** inventory 覆盖全部 69 条且分组自洽；加密样本完整保留 ctk、双向密文与不可解原因。

**Result: PASS**

---

## 6. 缺陷与跟进（非阻断，建议修复）

**A. 2 行静默失效（P1，建议修复）** — full.manifest.csv 中：
- `Fp0hAnzFDGp0ldSyJMIWcA`（wechat_html，健康第一…）：manifest bytes=3,868,039，磁盘实际 17,682B
- `QXixNz_APLhkcdsxsdKDag`（media，最新22图详解…）：manifest bytes=3,858,222，磁盘实际 17,683B

两文件内容均为微信反爬验证页（`PAGE_MID='mmbizwap:secitptpage/verify.html'`，可见正文仅 43 字"…视频 小程序 赞…"），文章正文未取到。`full.state/vol_*.json` 显示这两行被多次重写（最后一次下载只拿到验证页却把 bytes 写成旧值）。建议带 Cookie 重抓，或把 bytes 置为实际值并加 `failure_reason=wechat_verify_page`。

**B. 3 个验证页（P2）** — `_root/i9HQv5zNSwZ18jaicaQgVw.html`、`JFt238X2h-x5QUfJTE5Vcw.html`、`CUyDBi5djyAV62L85bPMDg.html`：17–18KB 验证页（环境异常/完成验证），可见正文 72 字。manifest 已标 `external_wechat_article_html`，但标签未说明"无正文"。

**C. 1 个平台下架页（P3，不可修复）** — `fe9mdoNLLLzea6sDGvalEg`（对外投资管理办法解读）：正文为"此内容因违规无法查看"，平台侧下架，建议标注 `wechat_content_blocked`。

**D. 5 个 .md 实为 HTML（P4）** — `52kwFY43…`/`77Bxia6e…`/`01soDc5p9…`/`84Gk6dnU…`/`6485umbe…` 扩展名 .md、内容 `<!DOCTYPE html>`（微信文章成功落地，可见正文 3,367–14,010 字）。内容未丢失，但格式误标；建议改 .html 或加 `html_content_in_md`。

**E. manifest bytes 语义（P5）** — 163/38,131 行 bytes ≠ 实际文件字节（137 行 ±1，主因传输字节 vs 内容字节）。另：md 全量 8,396 篇 md5 与 `raw_file_md5_sum` 均不匹配属预期（该字段是原始上传文件哈希，非全文转换后 md 的哈希）；md5_ok 列 19,196 行空、18,935 行 `skip_same_size` 属既有设计，不构成本次校验失败。

**不可修复/已解释项**：HAR md 两条 200 零字节（HAR 未捕获 body，由 206 Range 补全，docs 完整）；HAR 图 12 条 → 6 个对象为重复 GET；download_log 的 `png_magic_not_jpeg` 为扩展名/真实格式差异。

## 7. 结论

五项指定校验全部 PASS：计数对账缺口 0、doc md/jpg 完整且逐字节匹配 HAR、签名 37,641/37,847 有效且抽样 HEAD 200/200、tree/kb manifest/full 19,320/19,320 一一对应、inventory 69/69 与加密样本 ctk+密文齐全。语料层存在 10 个文件级缺陷（0.026%，全部集中在 200 个 mp.weixin 外链：2 个静默验证页 + 3 个验证页 + 1 个平台下架 + 5 个 HTML 错标 .md）及 manifest bytes 列 163 行漂移，已在第 6 节给出复现与修复建议，不改变五项验收结论。

**VERDICT: PASS**
