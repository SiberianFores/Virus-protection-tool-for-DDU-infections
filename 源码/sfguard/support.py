"""支持作者 / 赞助与联系方式（数据来自作者站点，地址已用二维码校验）。"""

AUTHOR = "SiberianFores"
INTRO = "如果这些内容或作品对你有帮助，欢迎赞助。全部款项用于站点维护与后续项目。"
NOTE = ("请按卡片标注的网络转账：USDC 与 ETH 走 Base，USDT 走 BNB Smart Chain，"
        "QTC 走 Quantus。三个 EVM 地址互不相同——发错网络时资产不会丢失，"
        "但会落到另一个账户上，需要切换网络并在对应账户里查看。")

WALLETS = [
    {
        "coin": "USDC",
        "network": "Base",
        "chain_id": "8453",
        "address": "0x7790D20D680B5DaE01Dd9132b0E9160E7F2DA0f1",
        "kind": "evm",
    },
    {
        "coin": "ETH",
        "network": "Base",
        "chain_id": "8453",
        "address": "0xF38e1AdE0216de257E0DA2802E93D1a32f95594a",
        "kind": "evm",
    },
    {
        "coin": "USDT",
        "network": "BNB Smart Chain",
        "chain_id": "56",
        "address": "0x6F9732A033Ab90BfaDc4401ccfc0F464652d91CD",
        "kind": "evm",
    },
    {
        "coin": "QTC",
        "network": "Quantus",
        "chain_id": "",
        "address": "qzmSh8cPe6KiXPtv5QeUPoKyRHB1oatvuaQMVVQHj4P8f3Xk8",
        "kind": "qtc",
    },
]

CONTACTS = [
    ("邮箱", "781028500@qq.com"),
    ("GitHub", "github.com/SiberianFores"),
    ("公众号", "西森小屋"),
]


def all_addresses() -> list[str]:
    return [w["address"] for w in WALLETS]


INTRO_EN = ("If my work has been helpful, you are welcome to sponsor it. "
            "All contributions go to site maintenance and future projects.")
NOTE_EN = ("Please use the network shown on each card: USDC and ETH on Base, USDT on "
           "BNB Smart Chain, QTC on Quantus. The three EVM addresses are different — "
           "sending on the wrong network will not lose the funds, but they will land in "
           "another account and you will need to switch networks to see them.")

CONTACTS_EN = [("Email", "781028500@qq.com"),
               ("GitHub", "github.com/SiberianFores"),
               ("WeChat", "西森小屋")]


def intro() -> str:
    from . import i18n

    return INTRO_EN if i18n.is_en() else INTRO


def note() -> str:
    from . import i18n

    return NOTE_EN if i18n.is_en() else NOTE


def contacts() -> list:
    from . import i18n

    return CONTACTS_EN if i18n.is_en() else CONTACTS