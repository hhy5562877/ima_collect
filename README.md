# ima_collect

ima.copilot PC 客户端知识库的**采集与归档工具链**。

采集目标：把「本人有权访问」的知识库目录结构与文档正文，完整、可校验地落地为
本地文件（Markdown / PDF / DOCX / HTML / 图片），并生成可追溯的清单。

> 仅用于个人数据备份与检索。订阅制知识库的正文版权归原作者，请勿再分发。

---

## 能力

| 阶段 | 做什么 | 入口 |
|---|---|---|
| 鉴权 | 从 Chromium 存储 / 进程内存取票；用 refresh_token 续期 | `ima_collect.session` / `ima_collect.token` / `ima_collect.live_session` |
| 枚举 | 遍历知识库目录树与全部媒体 | `scripts/03_crawl_tree.py` |
| 换签 | 走加密通道 `/cgi-bin/s/file_manager/get_media` 拿签名 URL | `scripts/01_refresh_signed_urls.py` |
| 落地 | 并发下载到 `<folder_path>/<title>`，分卷可续跑 | `scripts/11_fetch_full.py` |
| 校验 | 扩展名按魔数校正、清单与磁盘逐条对账 | `scripts/14_fix_ext.py` / `tests/` |
| 留证 | HAR 解析成接口清单、签名 URL、鉴权头 | `scripts/20_har_inventory.py` |

## 协议要点

三个非公开协议细节是这套工具的核心，完整推导见 `docs/02_crypto_protocol.md`：

1. **明文 CGI**（`/cgi-bin/`）：`x-ima-cookie` + `from_browser_ima: 1` + `x-ima-bkn = djb2(IMA-TOKEN) & 0x7FFFFFFF`。
2. **加密通道**（`/cgi-bin/s/`）：`x-ima-cm: 1` 时 body 为 `base64(iv12 + ct + tag16)`，
   16B AES key 经 **RSA-2048/OAEP(SHA-256)** 包裹放入 `x-ima-ckey`；响应头下发的
   `x-ima-ctk` 只是同一把 key 的租约，后续 `cm: 2` 无需重新 RSA。
3. **续期**：`POST /cgi-bin/auth_login/refresh`，`token_valid_time=7200`，
   refresh_token 不轮换，IMA-TOKEN 总寿命约 12h。

## 安装

```bash
git clone https://github.com/hhy5562877/ima_collect.git
cd ima_collect
python -m venv .venv && . .venv/Scripts/activate   # Windows
pip install -e .
```

## 使用

```bash
# 1. 取票（需先退出 ima.copilot，否则 Cookies 被独占锁定）
python -m ima_collect.session

# 2. 续期（票据 2h 有效，批量任务中途续一次）
python -m ima_collect.token

# 3. 全库换签（段 A 网络 + 段 B 合并）
python scripts/01_refresh_signed_urls.py

# 4. 并发落地，中断后原命令重跑即续
python scripts/11_fetch_full.py

# 5. 校正扩展名，回写清单
python scripts/14_fix_ext.py --apply
```

配置全部走环境变量，见 `ima_collect/paths.py`：

```bash
set IMA_KB_ID=<知识库 ID>          # 根目录文件夹号
set IMA_DATA_DIR=D:\ima_data      # 默认 ./data
set IMA_PROFILE_DIR=...            # 客户端 User Data\Default
```

## 产物

```
data/
├─ session.json                 活票（勿提交）
├─ signed_urls_refreshed.json   object_id → 签名 URL + 过期时间
├─ refresh_crawl.json           目录树 + 19014 条媒体元数据
├─ full/                        按 folder_path 还原的正文与封面
└─ full.manifest.csv            38131 行清单
```

清单字段：`object_id / media_id / media_title / object_kind / folder_path /
file_size / saved_path / http_status / bytes / md5_ok / failure_reason / t_expires_utc / url`

## 目录

```
ima_collect/     可复用库（api / crypto / session / token / live_session / refresh / paths）
scripts/         采集流水线（按 01→20 编号）
research/        协议逆向的一次性验证工具（保留过程，非主链路）
docs/            接口清单、加密协议推导、运行报告、校验报告
samples/         schema 样例（脱敏，无正文）
tests/           清单一致性与扩展名规则的单测
```

## 已知限制

- 活票只存在于 `ima.copilot.exe` 主进程内存时，磁盘快照不可用；需 `live_session` 扫内存。
- 签名由服务端 STS 生成，客户端无法自签；过期后必须重走 `get_media` 换签。
- COS 正文 md5 ≠ `knowledge_list.md5_sum`（原始上传件 vs 转码副本），不要把后者当校验基准。
- Windows 路径超长时脚本回退到 `_longpath/`，需在落地后归位。
