"""Turn a log signature into a stable template so Laya classifies each pattern once.

At thousands of logs per second the same few hundred patterns repeat. Masking variables
(IPs, numbers, ids) collapses them, and the template id is the cache key for Laya's labels.
"""

import hashlib
import re

_MASKS = [
    (re.compile(r"\b[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}\b"), "<mac>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?::\d+)?\b"), "<ip>"),
    (re.compile(r"(?<=<ip>)[/:]\d+"), "/<port>"),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<hex>"),
    # interface names: Junos ge-0/0/1.0, xe-0/1/2, ae3; vManage ge0/1; VCO GE3
    (re.compile(r"\b(?:ge|xe|et|fe|ae|irb|lo|em|fxp|me|vme|reth|st)-?\d+(?:/\d+)*(?:\.\d+)?\b", re.I), "<if>"),
    # versions and numbered names: v5, Branch-Std-v5, version 123
    (re.compile(r"(?<=[\-_ ])v\d+(?:\.\d+)*\b|\bv\d+(?:\.\d+)+\b"), "<ver>"),
    (re.compile(r"'[^']*'|\"[^\"]*\""), "<str>"),
    # free numbers, with an optional unit (167ms, 4%, 85C). Interfaces were masked above, and
    # numbers glued to a word (http503, AS65010 style ids) are kept on purpose.
    (re.compile(r"(?<![\w\-])\d+(?:\.\d+)?(?:ms|s|%|C|kbps|mbps|gbps)?(?![\w\-])", re.I), "<n>"),
]


def mask(text: str) -> str:
    out = text
    for rx, repl in _MASKS:
        out = rx.sub(repl, out)
    return re.sub(r"\s+", " ", out).strip()


def template_id(source: str, signature: str) -> tuple[str, str]:
    tpl = mask(signature)
    digest = hashlib.blake2b(f"{source}|{tpl}".encode(), digest_size=8).hexdigest()
    return digest, tpl
