"""
Plan3 Detector - 预处理模块
将原始包 payload 转换为模型输入 (bigram 编码 + tokenize)
逻辑来源: ET-BERT data_process/dataset_generation.py
"""
import binascii
from typing import List


def cut(obj: str, sec: int) -> List[str]:
    """将字符串按固定步长切分"""
    if len(obj) == 0:
        return []
    result = [obj[i:i + sec] for i in range(0, len(obj), sec)]
    try:
        remanent_count = len(result[0]) % 4
    except (IndexError, ZeroDivisionError):
        remanent_count = 0
    if remanent_count != 0:
        result = [obj[i:i + sec + remanent_count]
                  for i in range(0, len(obj), sec + remanent_count)]
    return result


def bigram_encode(hex_string: str, packet_len: int = 64) -> str:
    """
    将 hex 字符串编码为 bigram tokens
    来源: dataset_generation.py::bigram_generation()
    例: "5018ab" → "50 01 18 ab"
    """
    generated_datagram = cut(hex_string, 1)
    token_count = 0
    result = ''

    for idx in range(len(generated_datagram)):
        if idx != (len(generated_datagram) - 1):
            token_count += 1
            if token_count > packet_len:
                break
            merge_word_bigram = (generated_datagram[idx] +
                                 generated_datagram[idx + 1])
        else:
            break
        result += merge_word_bigram
        result += ' '

    return result.strip()


def packet_to_bigram(payload: bytes,
                     payload_max_bytes: int = 64,
                     skip_eth_ip_tcp: bool = True) -> str:
    """
    原始 payload bytes → bigram token 字符串

    Args:
        payload: 原始包数据 (从 IP 层开始或完整帧)
        payload_max_bytes: 取 payload 前 N 字节
        skip_eth_ip_tcp: 是否跳过 Ethernet/IP/TCP 头部 (46字节)

    Returns:
        space-separated bigram tokens, e.g. "50 01 18 ab ..."
    """
    if skip_eth_ip_tcp:
        # 跳过 Ethernet(14) + IP(20) + TCP(20) = 54 字节最小头部
        # 训练时用的 offset 是 92 个 hex 字符 = 46 字节 (从 IP 层开始)
        # 这里用更保守的 54 字节偏移
        payload = payload[54:]

    hex_str = binascii.hexlify(payload).decode()[:2 * payload_max_bytes]
    return bigram_encode(hex_str, packet_len=len(hex_str))


def tokenize_bigram(bigram_text: str,
                    tokenizer,
                    cls_token: str,
                    seq_length: int) -> List[int]:
    """
    将 bigram 文本 tokenize 为模型输入 IDs

    Args:
        bigram_text: bigram 编码后的文本
        tokenizer: BERT tokenizer 实例
        cls_token: CLS token 字符串
        seq_length: 序列最大长度

    Returns:
        token_ids + padding
    """
    tokens = [cls_token] + tokenizer.tokenize(bigram_text)
    src = tokenizer.convert_tokens_to_ids(tokens)
    seg = [1] * len(src)

    # 截断
    src = src[:seq_length]
    seg = seg[:seq_length]

    # Padding
    while len(src) < seq_length:
        src.append(0)
        seg.append(0)

    return src, seg
