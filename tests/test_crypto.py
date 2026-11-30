"""加密帧布局与 bkn 计算的回归测试。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ima_collect.crypto import ImaCipher


def test_iv12_tag尾部是唯一可用布局():
    key = b"0123456789abcdef"
    plain = b'{"hello":"world"}'
    blob = ImaCipher._gcm_encrypt(key, plain, ivlen=12)
    fr, out = ImaCipher._gcm_decrypt_candidates(key, blob)
    assert fr == "gcm-iv12-tail"
    assert out == plain


def test_错误key必须被tag拒绝():
    key = b"0123456789abcdef"
    blob = ImaCipher._gcm_encrypt(key, b"secret", ivlen=12)
    fr, out = ImaCipher._gcm_decrypt_candidates(b"fedcba9876543210", blob)
    assert out is None


def test_bkn为31位非负整数():
    from ima_collect.api import bkn
    for tok in ("a", "test-token-value", "x" * 176):
        v = bkn(tok)
        assert 0 <= v < 0x80000000


def test_bkn_djb2算法():
    """djb2: h=5381; h=h*33+ord(c)，最后取低 31 位。"""
    from ima_collect.api import bkn
    assert bkn("a") == (5381 * 33 + ord("a")) & 0x7FFFFFFF
