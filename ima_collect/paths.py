"""统一的路径与配置解析。

所有脚本只通过这里拿路径，不再各自拼 `../har_out`。
默认全部落在仓库根目录下的 `data/`，可用环境变量覆盖。
"""
import os

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

LOCALAPPDATA = os.environ.get("LOCALAPPDATA", "")


def _env(name, default):
    v = os.environ.get(name)
    return os.path.abspath(v) if v else os.path.abspath(default)


DATA = _env("IMA_DATA_DIR", os.path.join(REPO_ROOT, "data"))
HAR_DIR = _env("IMA_HAR_DIR", os.path.join(DATA, "har"))
SESSION_FILE = _env("IMA_SESSION_FILE", os.path.join(DATA, "session.json"))

INVENTORY = os.path.join(HAR_DIR, "inventory.json")
SIGNED_URLS = os.path.join(HAR_DIR, "signed_urls.json")
AUTH_REPLAY = os.path.join(HAR_DIR, "auth_replay.json")
ENCRYPTED_SAMPLE = os.path.join(HAR_DIR, "encrypted_sample.json")
DECRYPTED_MEDIA = os.path.join(HAR_DIR, "decrypted_media.json")

MEDIA_ENUM = os.path.join(DATA, "media_enum.json")
REFRESH_CRAWL = os.path.join(DATA, "refresh_crawl.json")
SIGNED_REFRESHED = os.path.join(DATA, "signed_urls_refreshed.json")
OUT_ROOT = _env("IMA_OUT_ROOT", os.path.join(DATA, "full"))
OUT_STATE = OUT_ROOT + ".state"
OUT_MANIFEST = OUT_ROOT + ".manifest.csv"
OUT_RETRY = OUT_ROOT + ".retry.json"
KB_TREE = _env("IMA_KB_TREE_DIR", os.path.join(DATA, "kb_tree"))
DOCS = _env("IMA_DOCS_DIR", os.path.join(DATA, "docs"))

PROFILE_DIR = _env("IMA_PROFILE_DIR", os.path.join(LOCALAPPDATA, "ima.copilot", "User Data", "Default"))
LOCAL_STATE = _env("IMA_LOCAL_STATE", os.path.join(LOCALAPPDATA, "ima.copilot", "User Data", "Local State"))
SESSIONS_DIR = _env("IMA_SESSIONS_DIR", os.path.join(PROFILE_DIR, "Sessions"))

KB_ID = os.environ.get("IMA_KB_ID", "")


def ensure_dirs():
    for p in (DATA, HAR_DIR, KB_TREE, DOCS):
        os.makedirs(p, exist_ok=True)
