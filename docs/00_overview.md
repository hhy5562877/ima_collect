# ima.copilot 知识库通用采集方案

面向：ima.copilot PC 客户端中任意「个人知识库 / 共享知识库 / 订阅知识库」的
目录结构与文档内容采集，输出 Markdown + 清单 CSV。

---

## 一、原理

ima.copilot 是 Chromium 壳应用，数据分三层：

1. **本地 Chromium 存储**（`%LOCALAPPDATA%\ima.copilot\User Data\Default`）
   - `Extension Cookies`：登录票据（Windows DPAPI + AES-256-GCM 加密）
   - `Local Storage`/`IndexedDB`：知识库页面缓存（UTF-16BE JSON）
   - `Sessions`：标签页快照，含阅读器签名 URL（最关键的全文入口）
   - `Service Worker/ScriptCache`：未混淆的 TypeScript 源码（接口协议来源）

2. **后端 CGI 接口**（`https://ima.qq.com/cgi-bin/`）
   - `knowledge_tab_reader/*`：目录树、清单、摘要（**明文可用**）
   - `file_manager/*`：媒体信息、上传凭据（**明文降级受限**）
   - `cgi-bin/s/*`：加密通道，需原生桥 RSA/AES 握手（**不可直接重放**）

3. **对象存储**（`skb.ima.myqcloud.com`，Tencent COS）
   - 文档实体（md/pdf/docx/jpg）
   - 必须带 `sign` 签名，签名由加密接口下发，有效期约 12 小时

### 鉴权机制

```
Header x-ima-cookie: PLATFORM=H5; CLIENT-TYPE=1001; WEB-VERSION=5.21.0;
                     IMA-GUID=...; IMA-UID=...; IMA-TOKEN=...;
                     IMA-REFRESH-TOKEN=...; UID-TYPE=2; TOKEN-TYPE=0
Header from_browser_ima: 1
Header x-ima-bkn: djb2(IMA-TOKEN) & 0x7FFFFFFF
Body: JSON（camelCase 入参由前端转 snake_case，服务端两种都接受）
```

`IMA-TOKEN` 过期返回 `{"code":600001}`。票据由应用原生层 `refreshToken` 刷新，
刷新后会写回 `Extension Cookies`（重新解密即可拿到新票）。

---

## 二、接口清单（实测）

### 目录与清单（明文，直接用）

| 接口 | 关键参数 | 说明 |
|---|---|---|
| `knowledge_tab_reader/get_knowledge_list` | `knowledgeBaseId`、`folderId`（子目录）、`limit≤50`、`cursor` | 目录列表；根目录传 KB ID，子目录额外传 `folderId` |
| `knowledge_tab_reader/get_folder_list` | 同上 | 子目录结构 |
| `knowledge_tab_reader/get_knowledge` | `knowledgeBaseId`、`mediaId` | 单文档元数据 + 300 字摘要 |
| `knowledge_tab_reader/search_knowledge` | `knowledgeBaseId`、`query`、`limit` | 语义检索，返回高亮片段 |
| `knowledge_tab_reader/get_knowledge_summary` | `mediaIds[]` | AI 摘要 |
| `knowledge_tab_reader/get_config` | `knowledgeBaseId` | 知识库配置 |

### 内容与凭据

| 接口 | 结果 |
|---|---|
| `file_manager/get_media`（明文） | 受限知识库返回 `action:2` + `toast:"请升级最新版本后再试"` |
| `file_manager/get_media`（`s/` 加密） | 返回 `jump_url_info.url`（**签名 COS 地址**），需原生桥 |
| `file_manager/get_simple_media` | 仅标题 + 提示 |
| `file_manager/get_upload_credential` | 返回 STS 临时密钥（只授权 `ima-media-prod` 桶，不能签 `skb`） |
| `file_manager/check_media_access_perm` | 返回权限状态：`access_status:1` = 可查看不可导出 |

### `knowledgeBaseId` 从哪来

打开知识库页面后，`get_knowledge_list` 第一层响应的
`current_path[0].folder_id` 就是 16 位数字 KB ID。
也可从 `IndexedDB` 缓存里搜 `knowledge_base_info`/`folder_id`。

---

## 三、四条采集路径（按权限复杂度排序）

### 路径 A —— 开放知识库（明文 API 直读）

适用：自己创建的知识库、未设「不可导出」的共享库。

```python
# 目录 + 清单
POST knowledge_tab_reader/get_knowledge_list
     {"knowledgeBaseId": KB, "limit": 50, "cursor": ""}
# 全文（若 introduction 完整）
POST knowledge_tab_reader/get_knowledge
     {"knowledgeBaseId": KB, "mediaId": MID}
```

### 路径 B —— 受限知识库（阅读器签名 URL）✅ 本项目采用

适用：`check_media_access_perm` 返回不可导出的订阅库。

1. 在应用内点开目标文档（markdown 查看器加载全文）
2. 应用生成
   `chrome-extension://<viewer>/markdown.html?originUrl=<签名COS地址>`
3. 从 `Sessions/Tabs` 快照捞该 URL（有效期 ~12 小时）
4. 直接 GET 该 `originUrl`，得到完整 Markdown 原文

单篇 URL 形如：

```
https://skb.ima.myqcloud.com/5/{cosPath}/file_manager/{objectId}.md
  ?imaQueryHidden=1
  &media_id={mediaId}
  &media_title={urlencoded title}
  &response-content-type=text/markdown; charset=utf-8
  &showToolBar=0
  &sign={signature}
  &t={expiry}
  &relatedSceneType=0
  &scene=4
```

### 路径 C —— 原生桥加密（完全自动化，需进程内调用）

适用：需要无人值守批量拉全库时。

加密协议（`/cgi-bin/s/*`）：

```
beforeRequest:  encryptData(body) → 密文 + 头
                x-ima-cm: 1(RSA) / 2(AES Token)
                x-ima-ckey（RSA 模式）
                x-ima-ctk（AES 模式）
afterResponse:  decryptData(cipher) → 明文 JSON
Token 缓存：x-ima-ctk / x-ima-ctk-expire（响应头）
错误码（Trpc-Func-Ret）：20004 拒明文 / 20005 加解密失败 / 20006 Token 失效
```

实现方式：在应用进程内注入脚本，调用
`chrome.imaFrame.invokeWithCallback({action:'encryptData'|'decryptData'|'refreshToken', params})`，
或启动时开启 CDP（`--remote-debugging-port=9333`）后从扩展 Service Worker 上下文发请求。
注意：ima 主进程会把调试端口改绑到固定本地端口（实测 5284，TLS + sctun 中间层，
不接受标准 CDP HTTP 协议），因此 CDP 注入在很多版本上不可用。

### 路径 D —— 页内自动化（最稳）

用 Playwright 接管 Chromium：
1. 以 `--user-data-dir` 指向 ima 的 user data 启动
2. 进入知识库页面，逐篇点击 → 拦截 markdown.html 的 originUrl → 下载
3. 文件保存为 `{目录}/{标题}.md`，与 `manifest.csv` 对齐

---

## 四、套件用法

```
kit/
├── extract_session.py   # 从 Extension Cookies 解密票据 → session.json
├── ima_api.py           # 鉴权客户端（cookie/bkn/重试）
├── crawl_tree.py        # 递归抓目录树 → tree.json + manifest.csv
└── export_docs.py       # 捞签名 URL 并下载全文（capture / watch）
```

```bash
python extract_session.py                    # 需先退出 ima
python scripts/03_crawl_tree.py $IMA_KB_ID ./data/kb_tree
python export_docs.py capture ./docs        # 从快照批量下载
python export_docs.py watch   ./docs        # 边点边抓
```

---

## 五、关键约束与坑

1. **limit 上限 50**，超过返回 `code:51 参数错误`。
2. **子目录必须带 `folderId`**，根目录不能带，否则 `code:51`。
3. **Cookies 被应用独占锁定**：必须完全退出进程才能 `shutil.copy`。
4. **票据跟随刷新**：应用重启后 `Extension Cookies` 会更新；旧票返回 600001。
5. **签名 12 小时过期**：`t` 参数是 Unix 时间戳；过期后重新在应用点开文档。
6. **受权限库**：`introduction` 恒为 300 字，不要误以为拿到了全文。
7. **STS 凭据有桶限制**：`get_upload_credential` 的密钥签不了 `skb` 桶。
8. **界面/接口差异**：`get_folder_list` 在根目录无效，走 `get_knowledge_list` 即可。
9. **单实例锁**：应用运行时用新参数启动会复用已有实例，调试端口不会生效。

---

## 六、合规提示

采集内容用于个人检索与学习；订阅制知识库的内容版权归属原作者（百宸律师事务所）。
批量再分发前应先取得权利人许可。
