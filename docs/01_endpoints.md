# ima.copilot 接口速查（源自 HAR `galileotelemetry.tencent.com_2026_11_29_06_51_29.har`）

抓包：Reqable 3.3.15，69 entry，窗口 `2026-11-29T13:44:00Z → 13:44:30Z`（约 30s，单次点开一篇受限文档）。
宿主分布：`ima.qq.com` 29 / `galileotelemetry.tencent.com` 23 / `skb.ima.myqcloud.com` 16 / `www.bing.com` CONNECT 1。

机器可读明细见 `inventory.json`（逐条含完整头/体与完整性标记）。本文是人工速查。

---

## 0. 公共约定

### 鉴权头（`ima.qq.com/cgi-bin/*` 明文接口）

| 头 | 值 / 来源 | 备注 |
|---|---|---|
| `x-ima-cookie` | `PLATFORM=H5; CLIENT-TYPE=256021; WEB-VERSION=5.24.4; IMA-GUID; IMA-Q36; IMA-IUA; IMA-UID; IMA-TOKEN; IMA-REFRESH-TOKEN; UID-TYPE=2; TOKEN-TYPE=14` | 4 个变体：5.24.4(18 条)/5.21.6(8 条)/5.16.2(2 条)/256005 无空格版(1 条，缺 WEB-VERSION/TOKEN-TYPE) |
| `x-ima-bkn` | `djb2(IMA-TOKEN) & 0x7FFFFFFF` = **465368678** | 已用 kit 同算法复算一致 |
| `from_browser_ima` | `1` | 全部明文接口必带 |
| `extension_version` | `5.24.4`（主流）/`5.21.6`/空 | 与 cookie 的 WEB-VERSION 同步 |
| `origin` | `chrome-extension://nkohmbngmopdajidckglcoehlaeepeoi`（主）/`…ebbbfiig…`/`…cbgfjbdck…`/`https://ima.qq.com` | 服务端 CORS 回显 |
| `content-type` | `application/json` | |
| `traceparent` / `user-agent` / `accept` | 随机 trace / `…IMA/150.0.7871.5584` / `application/json` | 非鉴权 |

请求体字段两种风格并存：明文接口用 **snake_case**（`knowledge_base_id`、`folder_id`），部分参数名与 kit 文档的 camelCase 等价。

响应统一含 `code`(0=成功) + `msg`；票据失效 `code:600001`；参数错误 `code:51`。

### 加密通道（`ima.qq.com/cgi-bin/s/*`）

| 头 | 含义 |
|---|---|
| `x-ima-cm: 1` | RSA 握手模式，配 `x-ima-ckey`（256B = RSA-2048 包裹的 AES key） |
| `x-ima-cm: 2` | AES Token 模式，配 `x-ima-ctk` |
| 响应 `x-ima-ctk` / `x-ima-ctk-expire` | 下发/续期 AES token（本次 77B raw token、expire=1795967060） |
| `Trpc-Func-Ret` | 20004 拒明文 / 20005 加解密失败 / 20006 Token 失效（本次无） |

请求与响应体均为 `base64(AES-256-GCM blob)`。详见 `encrypted_sample.json` 与 `_collect/kit/ima_crypto.py`。

---

## 1. `knowledge_tab_reader/*` —— 目录 / 知识库（明文，主路径）

### 1.1 `get_knowledge_base_list`
- 请求：`{"params":[{"type":1001,"cursor":"","limit":20},{"type":1002,…20},{"type":1004,…20},{"type":1005,…50}]}`
- `type`：1001 个人 / 1002 共享 / 1004 我发布的 / 1005 我加入的（本次未见 1003）
- 响应：`{code,msg,results:[{type,knowledge_base_list_name,is_end,next_cursor,knowledge_base_list:[…]}]}`
- 每库关键字段：`id`、`basic_info{name,description,creator,knowledge_total_size,size,update_timestamp_sec}`、`permission_info{access_status,visible_export_status,join_type,forbid_member_access_content}`、`user_permission_info{role_type}`、`member_info{member_count}`
- 本次 9 库：个人 1（`IMA_UID_PLACEHOLDER`）、共享 3（公文写作(精华)/小红书/七田真）、我发布的 1（公文写作）、我加入的 4（目标知识库见 `IMA_KB_ID`）

### 1.2 `get_knowledge_list` —— 目录逐层
- 请求：`{"sort_type":9,"need_default_cover":true,"knowledge_base_id":os.environ.get('IMA_KB_ID', ''),"folder_id":"folder_7497670897728775"|"folder_7497675117177797"|"<省略=根>","cursor":"","limit":50,"version":"<KB更新时间戳+版本>","ext_info":{}}`
- 响应：`{code,current_path:[{folder_id,name,parent_folder_id}],knowledge_list:[…],next_cursor,is_end,is_update,version,knowledge_base_info,total_size}`
- `knowledge_list[]` 条目字段（全量 40+）：`media_id`、`title`、`media_type`(7=MD / 99=文件夹)、`file_size`、`md5_sum`、`introduction`(≈300 字摘要)、`abstract`(AI 摘要)、`access_status`、`raw_file_url`、`parsed_file_url`、`source_path`、`cover_urls[]`、`parent_folder_id`、`create_time`/`update_time`（毫秒字符串）
- `cover_urls` 两种形态：文件夹用 `fe-img.ima.myqcloud.com` 默认图标（非 skb，未纳入 `signed_urls.json`）；md 文档用 `skb.ima.myqcloud.com/<uuid>.jpg?t&sign&imageMogr2`（已纳入）
- 本次实测三层（entry 16 → 27 → 31/45）：
  - 根（`folder_id` 省略，经 `get_knowledge_base_home_page` 触发）：6 个文件夹 —— 域内法律法规 / 域外法律法规 / 材料暂存 / 实务操作指南 / 百宸律师事务所介绍 / 新兴产业
  - `folder_7497670897728775`（实务操作指南）：23 项，**全部 `media_type:99` 文件夹**，即 A–W 字母分类（A.基金设立与合规 … W.行政监管与调查）
  - `folder_7497675117177797`（F.反垄断与国家安全审查）：6 篇 `media_type:7` md（F01–F06），`is_end:true`、`next_cursor` 空
- 遍历提示：`media_type:99` 即目录，递归时用其 `media_id`（`folder_xxx`）作下次请求的 `folder_id`；叶子文档拿 `raw_file_url` 去换签名 URL
- 关键：`raw_file_url` 即 COS 对象路径（`5/YrkZEKcA9ppxheUaQN7O4D/file_manager/<obj>.md`），与签名 URL 的 path 前缀一致；`md5_sum` 是**原始文件** md5（≠ 抓到的 md 全文 md5，见 §5）

### 1.3 `get_knowledge_base_home_page`
- 请求：`{"knowledge_base_id":os.environ.get('IMA_KB_ID', ''),"knowledge_list_req":{…同 get_knowledge_list，folder_id=KB ID…}}`
- 响应：`{code,intro_rsp,list_rsp(type=2),msg}`；`list_rsp` 结构与 1.2 同，`total_size`=19315、`next_cursor`=`CAY=`

### 1.4 `check_content_status_in_knowledge_base`
- 请求：`{"media_type":7,"file_desc":{"name":"F06_….md","file_size":13533},"src_media_id":"markdown_…"}`
- 响应：`{code:0,exist:false,knowledge_base_names:[],msg}` —— 判断该文档是否已存在于目标库（去重用）

### 1.5 kit 已有但本次未出现的（`get_knowledge` / `search_knowledge` / `get_knowledge_summary` / `get_config` / `get_folder_list`）
本次会话只浏览目录 + 打开 1 篇，未触发搜索/摘要；协议从 `_collect/通用采集方案.md` §二沿用，字段命名按 snake_case。

---

## 2. `file_manager/*` —— 媒体权限与加密入口

### 2.1 `check_media_access_perm`（明文）
- 请求：`{"media_id":"<MEDIA_ID>","share_id":"","source_knowledge_base_id":""}`
- 响应：`{code:0,data_source:0,media_audit_status:2,media_parse_state:2,media_perm_info:{access_status:1,action:1,toast_text:"当前内容已被设为可查看、不可导出"},msg,pay_type:0,role_type:2,word_count:4831}`
- `access_status:1` + `action:1` = 可查看不可导出 → 走阅读器签名 URL（路径 B）

### 2.2 `s/file_manager/get_media`（加密，本次唯一 `s/` 调用）
- 请求：`x-ima-cm:1` + `x-ima-ckey`(256B) + base64 密文 244 chars/182 B
- 明文等价体（取自同 media_id 的 entry 48）：`{"media_id":"markdown_…","share_id":"","source_knowledge_base_id":""}`
- 响应 200，`content-length:3140`，base64 密文 2353 B；响应头 `x-ima-ctk`(77B) / `x-ima-ctk-expire:1795967060`（=2026-11-29T15:44:20Z）
- **重点**：明文设计上应返回 `jump_url_info.url`（签名 COS 直链）。本次抓包处在 `事件 46→48→51→52→53→54` 之间：密文响应未被 HAR 记录成明文，无法从明文确认 jump_url；但 HAR 里紧接着出现 `check_perm`(48) → `HEAD/GET` 签名 md(51/52/54)，说明签名 URL 已经由这条加密响应（或此前会话缓存）驱动。此样本供 auth-crypto 解密验证。
- **能否离线解密**：不能。`x-ima-ckey` 是**服务端 RSA 公钥**加密的客户端随机 AES key，HAR 与 kit 都只有公钥，没有私钥。可选路径：①原生桥 `decryptData`；②拿响应 `x-ima-ctk` 走 `x-ima-cm:2`；③重放同一 (ckey,body)，响应会换 nonce。
- **本机重放实测（2026-11-29T14:18:53Z，HAR 抓包后 34 分钟）**：HTTP 200、`content-length:3140`、长度与 HAR 完全一致、密文不同（服务端每次换 nonce）、新 `x-ima-ctk` 正常下发 → 原始 ckey+密文对在十分钟级窗口内可直接重放。结果记录在 `encrypted_sample.json` 的 `replay_verification`。

### 2.3 kit 已有、本次未出现
`get_simple_media`、`get_upload_credential`（STS）、`get_media` 明文降级版 —— 见 `_collect/通用采集方案.md`。

---

## 3. `history/*`

### 3.1 `get_history_list`（4 次，2 种 body）
- 全局：`{"cursor":"","filter":3,"limit":20,"version":"0000000000000"}` → `next_cursor:"IAE="`, `histories:[]`, `total_size:"0"`
- 库内：`{"by_knowledge_base_id":os.environ.get('IMA_KB_ID', ''),"folder_id":"folder_7497670897728775","session_id":"","limit":20,"cursor":"","filter":3}` → 同结构空
- 响应：`{code,conf:{icons:{0..2:{common,night}}},histories[],is_end,is_update,last_session,next_cursor,version,total_size,msg}`

### 3.2 `add_web_history`
- 请求：`{"web_history":{"icon":"chrome-extension://cbgfjbdckbpenliighcjcbjfiihnnkfe/favicon.ico","title":"F06_滥用市场支配地位认定与应对.md","url":"chrome-extension://cbgfjbdckbpenliighcjcbjfiihnnkfe/markdown.html?originUrl=<urlenc 签名 URL>"}}`
- 响应：**`{"code":51,"msg":"参数错误"}`** —— 该 body 结构（至少缺/多了字段）不被接受，别照抄
- 用途：把阅读器里打开的文档写进「网页历史」；`originUrl` 即签名 COS 全文链接（对提取签名 URL 很有价值，但本次调用失败）

---

## 4. `model_manage/get_models`（6 次，2 种 scene）

- 请求：`{"scene":1}`（对话/挑选场景，2 次）→ 5566B，含 `official_100000 默认模型`、`official_paid_*` 等
- 请求：`{"scene":0}`（设置页，4 次）→ 2742B，含 `official_1003/1004 Hy4 flash`、`sub_model_infos`、`is_default_enhancement:true`
- 响应：`{code,msg,models:[{model_id,model_name,model_type,short_model_name,icon_url,model_token_copywriting,enable_enhancement,sub_model_infos,sub_model_types,tags,is_default,is_new}],is_default_enhancement,preferred_model_id,red_dot_version,show_config_customize_interface,version}`
- 无鉴权特殊性，同一套头

---

## 5. `activity_center` / `activity_tab` / `report_svr`

| 接口 | 请求 | 响应要点 |
|---|---|---|
| `activity_center/query_activity` | `{"activity_type":2}`×3 / `{"activity_type":1}`×1 | `{activity_info:{activity_id,activity_name,activity_type,data_md5,end_time,…},code,has_activity,msg,topic_activity_info}` |
| `activity_tab/get_available_activities` | `{"scenes":[1,2]}` | `{activities:[{activity_id,activity_type,infos:{1:{…},2:{…}},need_red_dot,rule,status,user_type}],code,msg}` |
| `activity_tab/check_user_device` | `{}`（2B） | `{activity:{…rule 长文…},code,mobile:{download_url,status},pc:{download_url,status=2},msg}` —— 判定是否已装双端 |
| `report_svr/report` | `{"scene":"knowledge_list_view","param":{"knowledge_base_id":os.environ.get('IMA_KB_ID', '')}}` | `{code:0,msg:"ok"}` 埋点 |

---

## 6. Galileo 埋点（`galileotelemetry.tencent.com`，23 条 = 20 collect + 3 whitelist）

### 6.1 `POST /collect`
- 请求体：`{"topic","bean":{"uid","aid","env","platform","netType","vp","sr","referer"},"ext":"<json string>","scheme":"v2","d2":[{"fields":"<json string>","message":…}]}`
- `topic`：`SDK-8252ca67359fbfb43771`(14) / `ima`(6)；`uid` 有时 `"undefined"`
- `ext` 里含 `app_id`(copilot / copilot-browse-home)、`js_version`、`url`(扩展页)、`guid`、`q36`、`qua`
- 响应 21B `{"code":0,"msg":"ok"}` 或空（204 式）
- `d2[].fields` 事件类型样本：`page_performance`、`web_vitals`、`api`、`pv`、`session`、`error`、`replay`；body 最大 137 KB

### 6.2 `GET /aegiscontrol/whitelist?uid=<IMA-UID|undefined>&topic=<topic>`
- 响应：`{code,msg,is_in_white_list,sample_map:{api:100,…error:50…},server_time,start_server_time}` —— 采样率控制
- 纯遥测，与知识库采集无关；`uid` 是 IMA-UID，属弱关联标识

---

## 7. skb COS 通道（`skb.ima.myqcloud.com`，16 条）

### 7.1 `.md` 全文（4 条：GET 206 range / HEAD 2 / GET 206 全量）
- path：`/5/YrkZEKcA9ppxheUaQN7O4D/file_manager/01a16905d8cb7565b46b9e026e864319.md`
- query：`imaQueryHidden=1&media_id=markdown_…&media_title=<urlenc>&response-content-type=text/markdown; charset=utf-8&showToolBar=0&sign=<REDACTED>&t=6b0cd4f4`
- 请求头：`user-agent`、`accept:*/*`、Range 可选；**不带 cookie/bkn**（纯签名鉴权）
- 响应：`server: tencent-cos`，`content-type: text/markdown`，`content-length: 13533`，`content-range: bytes 0-13532/13533`，`etag:"3876051c6da1b786bd0423c817c1b470"`，`x-amz-hash-crc64ecma: 3396717917789856833`，`last-modified: Fri, 23 Oct 2026 13:49:13 GMT`
- 本次 HAR 保存的 4831 字符 = 13533 字节全文（CJK 多字节，非截断；已用 utf8 长度校验一致）

### 7.2 `.jpg` 封面（12 条 GET）
- path：`/5/YrkZEKcA9ppxheUaQN7O4D/<uuid>.jpg?t=<hex>&sign=<hex>&imageMogr2/size-limit/15k!`
- 实际内容类型 `image/png`（COS 按对象实际格式返回），`server: tencent-ci`，`size` 头 29–32 KB
- `imageMogr2/size-limit/15k!` 是图片处理参数，不参与签名；`sign`+`t` 决定授权
- 6 个封面对象（=F01–F06 六篇文档），每对象 2 个 t 变体（`6b0c448c` 列表页 / `6b0cd4f3` 阅读器页），后续 `cover_urls` 又给了第 3 个 t（`6b0cd4f4`）

### 7.3 签名 `t` 解码
`t` 是小写十六进制 Unix 秒：`6b0c448c`→2026-11-29T15:28:12Z（≈1h44m 后过期）、`6b0cd4f3`→2026-11-30T01:44:19Z（≈12h）、`6b0cd4f4`→01:44:20Z。签名有效期因此**并非固定 12h**，以 `t` 为准；页面缓存的列表页（`6b0c448c`）更短。

### 7.4 `signed_urls.json` 汇总
- 19 条不同 URL 字符串 = 7 个 COS 对象 × 多签发：
  - `01a16905d8cb7565b46b9e026e864319.md`：1 条（F06 全文，4 次 HAR 访问同 URL：GET range/HEAD×2/GET 全量）
  - 6 个 `.jpg` 封面（对应 F01–F06）：18 条 = 每对象 3 个 t 变体，其中 `6b0c448c`（6 条，实抓）+ `6b0cd4f3`（6 条，实抓）+ `6b0cd4f4`（6 条，仅来自响应 JSON 的 `cover_urls`，未实抓）
- 13 条在 HAR 中有响应字节（12 图 base64 + 1 md 文本），6 条仅内嵌于响应 JSON
- 构建时刻（2026-11-29T14:07Z）19 条全部未过期；最早 15:28Z 失效
- **md5 交叉校验**：`knowledge_list` 的 `md5_sum` 是原始上传文件 md5；HAR 抓到的 md 正文 sha256=`006df002…`、etag=`"3876051c6da1b786bd0423c817c1b470"`、md5(`3876051c…`) ≠ `md5_sum(77345234…)`，说明 COS 上是转码/重排后的文本副本，别拿 `md5_sum` 校验 md 正文

---

## 8. 与 `_collect/kit/ima_api.py` 的差异（需要覆盖）

| 项 | kit 默认 | HAR 实测 |
|---|---|---|
| `CLIENT-TYPE` | `1001` | `256021`（主）/`256005`（web history） |
| `WEB-VERSION` / `extension_version` | `5.21.0` | `5.24.4`（主流），另有 5.21.6 / 5.16.2 |
| `TOKEN-TYPE` | `0` | `14` |
| cookie 分隔 | `"; "` | 主流 `"; "`，但 entry 55 为无空格 `;`，解析要 strip |
| body 命名 | snake_case | snake_case（一致） |

bkn 算法与结果一致（465368678）。`replay_curl.sh` 已按 HAR 值还原，且不再依赖 kit 的默认常量。

---

## 9. 实测验证（2026-11-29T14:07–14:23Z，原 HAR 未改动）

| 命令 | 结果 |
|---|---|
| `bash replay_curl.sh bkn` | header=465368678 / computed=465368678 一致 |
| `bash replay_curl.sh kb_list` | HTTP 200，`{"code":0,"msg":"ok","results":[…9 库…]}` 票据仍有效 |
| `bash replay_curl.sh image` | 6/6 封面 `200`，字节数与 HAR 完全一致（29619–32150） |
| `bash replay_curl.sh md_head` | `200`，`Etag:"3876051c6da1b786bd0423c817c1b470"`，`Content-Length:13533` |
| `bash replay_curl.sh md_get` | 13533 字节，md5=`3876051c6da1b786bd0423c817c1b470`，与 COS etag 一致（全文完整） |
| `bash replay_curl.sh encrypted_get_media` | `200`，3140B，新 ctk 下发，密文与 HAR 不同（nonce 轮换） |

结论：明文通道（目录/权限/清单）+ 签名 COS 通道（md/jpg）在本机可直接复用；加密通道可重放但响应需原生桥密钥才能解。
