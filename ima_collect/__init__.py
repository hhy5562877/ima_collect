"""ima.copilot 知识库采集工具包。

模块:
    api           明文 CGI 客户端（cookie/bkn/重试）
    crypto        加密通道 /cgi-bin/s/*（RSA-OAEP + AES-128-GCM）
    session       从 Chromium 存储提取票据
    token         用 refresh_token 换新票
    live_session  从进程内存/缓存找回活票
    refresh       全库换签（段 A 网络 + 段 B 合并）
"""
__version__ = "1.0.0"
