"""偵測規則。新增規則時加入 RULES，並更新 docs/modules.md。"""

from .base import Rule
from .login import anomalous_login, brute_force, distributed_brute_force, password_spraying
from .traffic import attack_signature, outbound_transfer, path_scanning, request_flood

RULES: tuple[Rule, ...] = (
    brute_force,
    password_spraying,
    anomalous_login,
    distributed_brute_force,
    request_flood,
    path_scanning,
    attack_signature,
    outbound_transfer,
)
