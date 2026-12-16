"""Download the Laya English checkpoint into models/laya (about 810 MB)."""

import os
from pathlib import Path

os.environ.setdefault("HF_HUB_DISABLE_XET", "1")  # plain HTTPS, works behind strict proxies

from huggingface_hub import snapshot_download

target = Path(__file__).resolve().parent.parent / "models" / "laya"
snapshot_download("convaiinnovations/laya", local_dir=str(target),
                  ignore_patterns=["multilingual/*", "typed-decisions/*", "eval/*", "assets/*"])
print(f"Laya ready at {target}")
