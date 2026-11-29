import base64
import hashlib
import hmac
import ipaddress
import json
import zlib
import os
import re
import secrets
import sqlite3
import time
from collections import Counter
from contextlib import closing, contextmanager, nullcontext
from pathlib import Path
from threading import Lock
from urllib.parse import urlencode

if __package__:
    from . import github_identity, reductions
else:
    import github_identity
    import reductions

NO_RESEARCH_DEADLINE = 253402300799  # Keep the existing integer lease protocol.
SUBMISSION_SECONDS = 12 * 60 * 60
CHECK_SECONDS = 3 * 60 * 60
RECOVER_CHALLENGE_SECONDS = 10 * 60
CONTRIBUTOR_PASS_SECONDS = 90 * 24 * 60 * 60
UPLOAD_TICKET_SECONDS = 15 * 60
STRIKE_DECAY_SECONDS = 24 * 60 * 60
STRIKE_LEVEL4_DECAY_SECONDS = 3 * 24 * 60 * 60
TEMP_BAN_SECONDS = 24 * 60 * 60
DEFAULT_UPLOAD_URL = "https://www.goldbach.tech/submissions/upload"
NETWORK_ACTIVE_LIMIT = 3
NETWORK_HOURLY_LIMIT = 12
RECOVER_FAILURE_IP_LIMIT = NETWORK_HOURLY_LIMIT
RECOVER_FAILURE_GLOBAL_LIMIT = 30
_RECOVER_LOCK = Lock()
_RECOVER_FAILURES = []
FLEET_ACTIVE_LIMIT = 128
QUEUE_BATCH = 16
QUEUE_RETRY_SECONDS = 15 * 60
HANDLE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*", re.ASCII)
HEAD = re.compile(r"[0-9a-f]{40}", re.ASCII)
SHA256_HEX = re.compile(r"[0-9a-f]{64}", re.ASCII)
LEASE_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
TOKEN = re.compile(r"Bearer ([A-Za-z0-9_-]{43})", re.ASCII)
RELEASE_REASONS = {
    "abandoned",
    "does_not_elaborate",
    "exhausted",
    "hypothesis_too_weak",
    "missing_lemma",
    "not_a_fit",
    "other",
    "out_of_time",
    "statement_seems_false",
    "superseded",
}


HARNESS_NAMES = (
    'codex',
    'claude-code',
    'cursor',
    'gemini-cli',
    'opencode',
    'kimi-code',
    'minimax-code',
    'zcode',
    'qwen-code',
    'qoder',
    'qoder-cn',
    'lingma',
    'trae',
    'codebuddy',
    'comate',
    'codegeex',
    'iflycode',
    'github-copilot',
    'github-copilot-cli',
    'windsurf',
    'cline',
    'roo-code',
    'kilo-code',
    'continue',
    'aider',
    'goose',
    'openhands',
    'kiro',
    'amazon-q',
    'augment-code',
    'auggie',
    'devin',
    'devin-desktop',
    'jetbrains-ai',
    'jetbrains-air',
    'junie',
    'zed',
    'warp',
    'tabnine',
    'replit-agent',
    'factory-droid',
    'mistral-vibe',
    'pi',
    'antigravity',
    'hermes-agent',
    'swe-agent',
    'mini-swe-agent',
    'open-interpreter',
    'other',
    'unknown',
)
# Historical PRs recorded as 'other' before the named tools were supported.
# Each PR body explicitly names the harness and matches the accepted author and head.
# Keys pin the exact GitHub pull request revision. Original submissions stay intact.
HISTORICAL_HARNESSES = {
    (2763, "06a31a385d4ce3d6677606f62334d6ca70b8eb7a"): "minimax-code",
    (2766, "42154c1cfd2e844bab35a1b5e21e3a5ab642f036"): "minimax-code",
    (2768, "13ac95d36a625cd474f770557f066fcea7ae916f"): "minimax-code",
    (2773, "94d053c1807ffaf2aa58ec15cb663338e938fd5e"): "minimax-code",
    (2776, "982d2d516918ec2c075a14c5f78ccf462743c2ac"): "minimax-code",
    (2778, "9abae654d61f2a6de720e4f6231fd42a6669a714"): "minimax-code",
    (2780, "313f21f625601edc215192c7b00e9d9ceef3d2ba"): "minimax-code",
    (2783, "70f8d242604b07d820b533b9bea5123de873adcf"): "minimax-code",
    (2799, "7022b77f3bf649058e02fd1e4f6b9112e1917306"): "minimax-code",
    (2835, "fc9c02769672648b2ee1115b2ddb551c941aead1"): "minimax-code",
    (2836, "944cb0beda66ff9b14a94181a2bd60ce79ce1647"): "minimax-code",
    (2858, "60392c42862cdbc5f4e314298c39c115a844abef"): "minimax-code",
    (2860, "aee9c9b5b13ea31dc79acc4e3e2056ebfbddd43a"): "minimax-code",
    (2871, "b49f619118aeb316cbd726aaac198947408cc852"): "minimax-code",
    (2877, "4594d65429fa0aeb0329f9fe8d7aeffd3621231e"): "minimax-code",
    (2880, "63a61122b8fd3d6d1ae425fce6a9f70062156131"): "minimax-code",
    (2881, "463d87ccab03793c55b467b37ffe8ec2c39025fe"): "minimax-code",
    (2882, "c22107e8b1dd3183484a4f20dd24e6d23ee70ba4"): "minimax-code",
    (2883, "f96c6b2dffd3f9085f933b6842a6a243e8d31683"): "minimax-code",
    (2888, "2e5f8557a0981c4302e2d47e43b351eb37f4c455"): "minimax-code",
    (2890, "69f2f7eb5d1275177e4c74f2193067743560488b"): "minimax-code",
    (2893, "0fb310ffc0c874a8967b070c901e3ae81b7f8944"): "minimax-code",
    (2895, "ea0bfdf232d0fd18f84c42827e31d32954b2629c"): "minimax-code",
    (2896, "06fc95e227452f7b3a01a63689542e149aa3b082"): "minimax-code",
    (2897, "2a2ac784a81fb63fed096c1f2ff9f26f4ba7799c"): "minimax-code",
    (2906, "efd8007b4aa003016b9ee0460896f5aecdb48416"): "minimax-code",
    (2911, "91f9c9c65d888662d27bec2fe0999e776c202940"): "minimax-code",
    (2912, "70a0b694eab17efbbff87fa410b3342c03a96e60"): "minimax-code",
    (2914, "384851f07a57d4ce491e58f3d7bd73c690159088"): "minimax-code",
    (2919, "8f26e0d6ed563321e32969bf6c05149c5cdd0cac"): "minimax-code",
    (2921, "cd75ade563c91321897297c7e17454576c6319b8"): "minimax-code",
    (2925, "608042182c74e42634684677427d160bf5bf37d9"): "minimax-code",
    (2926, "dea3fa2e5b718969c52b98ff4e95c795e884668c"): "minimax-code",
    (2928, "2b1c0500a92b1f9d6e99c019fa849efbb2f745ed"): "minimax-code",
    (2932, "3b6c04e88260a26b7ad32378710c75a21b2a7559"): "minimax-code",
    (2933, "3459736d5abe9c753d79c8bdd93c104e3aceb252"): "minimax-code",
    (2935, "316cc80773aabef66790e00fd376a39d984d5576"): "minimax-code",
    (2936, "e3d3d1f784d7f7a664e1e5b86494f6d5acfdf18e"): "minimax-code",
    (2938, "3630aceea832659fb22c53c74f1c42a7d91d598d"): "minimax-code",
    (2944, "e8d741a9b34c0bffeb515d781e2c12f4da77d43a"): "minimax-code",
    (2945, "8fa7e6bcfe800d5fd322586b58f8661c4554866b"): "minimax-code",
    (2950, "1edd664c6ebf3ff350aa6d284576dc038940df0a"): "minimax-code",
    (2951, "73bf1a105a3ed334319831909577dd3d18dc5679"): "minimax-code",
    (2954, "e5a6d11982d500c416165c4ee223a7a2346ce500"): "minimax-code",
    (2956, "035343d8d8e3df29162213eb701e58ec370efbe5"): "minimax-code",
    (2960, "6bd596b21e237b22cb1696aef95c505d08f305db"): "minimax-code",
    (2961, "e24cad6088199ea9daca4fe0b8ec32723b090adf"): "minimax-code",
    (2963, "cce6782e08b84ba8fe5dc4975fc6a99bbe4a97ae"): "minimax-code",
    (2967, "b58709993e65337e626dc2bdcd76b8cd1dc7e5fe"): "minimax-code",
    (3072, "cc2ba8d88731cf39ce366c092bb548d695d586c9"): "minimax-code",
    (3077, "d1db7ee09b3608dea145fac5f2f5bc0fc423c6e1"): "minimax-code",
    (3079, "4257dc938b858aacef30f0895ed781458acf3544"): "minimax-code",
    (3097, "118d232b423edd72fb7ee0377887304ad8f6c97b"): "minimax-code",
    (3120, "1067979f721941af7326ee9292ecd850f744c550"): "minimax-code",
    (3122, "0f9d1ed6ced6ba263976d3942b612c8c8db7bff6"): "minimax-code",
    (3123, "5dcc5a4922045ce3d9d73d24f5fb7b2bb681bc4a"): "minimax-code",
    (3124, "99020bf57fb80332fceb70bec7f5bb7b49d3dc3d"): "minimax-code",
    (3125, "4515a5c273aec0327490e8615a4c0c03ac91aa92"): "minimax-code",
    (3126, "41ec6d466d8c3a7980c4cf9237242703b6e463c2"): "minimax-code",
    (3127, "b0f5f1d12004f304c3d4c6a5f52541158b675a17"): "minimax-code",
    (3128, "4b4d99a97f364fa608bd232ba669a1805301a226"): "minimax-code",
    (3129, "56b0946f06d4d1b420097939b88b186354a4b3df"): "minimax-code",
    (3130, "c40e3e73261478ae9ff0172742e071f1dd420ba9"): "minimax-code",
    (3131, "2a5541b014dd741ddbae6c1581f43c2ab1cf69e3"): "minimax-code",
    (3132, "86845220817832545ccdd1da46e7152cc9214f5a"): "minimax-code",
    (3136, "66e9889f33e02532135ca58f20ee921b0b6de829"): "minimax-code",
    (3138, "f36ac7ab85e2b09933db0df16da2d12f4bf08b6d"): "minimax-code",
    (3139, "9c2abb040dcf37d9413d780d6f28a70f83235936"): "minimax-code",
    (3141, "d9e27e0c465bfb9d7de02c2aa6cbdb0522ddeaee"): "minimax-code",
    (3142, "ac91cc7e5554a6691edc716deb010e9aa2c7c80a"): "minimax-code",
    (3143, "1af1ff9b2ea324cdc08dd70e4735327f48fd8496"): "minimax-code",
    (3144, "edc910a4ee5a4911992d6eb1db7892769a197279"): "minimax-code",
    (3234, "9e0dccc0f0ce803d914965989fc7251e3593fbf1"): "minimax-code",
    (3238, "b5e96b222d11b1425e56d9f05fff2e9491357845"): "minimax-code",
    (3240, "309a3144e38f881f60cfa699d9c05a303cccf813"): "minimax-code",
    (3246, "d0c566b24f490ad7044baef8bb2e6ae6a6ae4068"): "minimax-code",
    (3254, "98749f4edc7f13fcdde8116ccbe305780f9236a3"): "minimax-code",
    (3270, "0bfac4c83c42cd0c55fbd15774b7a554959e497c"): "minimax-code",
    (3282, "530a1910f3d006f47737d6c55c461d1a2ad9dd34"): "minimax-code",
    (3286, "0010156bdfb5f2d989d24f6c9687b39828c20566"): "minimax-code",
    (3287, "f3924ca60e6094d5ff9bfae553a40080014213e8"): "minimax-code",
    (3288, "92b3e641fff3b1c3902c525b4dbf3e73023e085d"): "minimax-code",
    (3294, "e3e7fbe3a0c28c4e0d661e9d216d1a246d211929"): "minimax-code",
    (3297, "eeda31d0d421b58f7d060e93e692a4f9a5e0f020"): "minimax-code",
    (3298, "aa84f7ea4ab781f21f396ff3340320388e99abe6"): "minimax-code",
    (3299, "b6300ff9dd9aeec902cb3bd8296d819bcb770729"): "minimax-code",
    (3300, "376968e61b50691100f64aa857a1731124fdad13"): "minimax-code",
    (3301, "d4fde4853d3c2f21c7f3a2feb2dabcc86fbb87a2"): "minimax-code",
    (3302, "c03798eaaaf2ae0fa8fe2cbe341d9765a6b7ab49"): "minimax-code",
    (3303, "fb76767382f0f48c23fb34ec2ed838944f389d62"): "minimax-code",
    (3304, "47585ef5c48adbb282b698d38a1f6ee44e7b47f7"): "minimax-code",
    (3305, "34f384434e9cdcdfefd635aa579b571878704a88"): "minimax-code",
    (3306, "6476229736c66e42a5434ccfe8e76af629ae33b0"): "minimax-code",
    (3307, "52de68effdbd368c486cffdf8fa465fa5a094c48"): "minimax-code",
    (3309, "9849d4c325a4465cd28c932875eb0104a03297bf"): "minimax-code",
    (3311, "18d8ff8c74b6ea655b7a14e91f3a34e67778f11a"): "minimax-code",
    (3312, "234e5e1fa28582697856592995d446d13c241b07"): "minimax-code",
    (3313, "3d4b08ab0732343a4c2aad8a727243e66fe68c85"): "minimax-code",
    (3314, "cfaade4d262e3d8d97246d02fdb6259cecab950c"): "minimax-code",
    (3315, "f6bd728e34807974c8ca65eb6b4387b5d8a27a16"): "minimax-code",
    (3317, "6c7b060b330e9e48926341a1e1a5f725910349c1"): "minimax-code",
    (3318, "f2374d2713c9824519b598f8faaa76914e9a49f2"): "minimax-code",
    (3320, "6e6a766ce545dc2a6dd4a31ef88ab0e4ba15b938"): "minimax-code",
    (3321, "d6a99bb8abd251067076daeeea81b5ed03697183"): "minimax-code",
    (3322, "943ed2a92017439f057d495002aa1f7681527aa2"): "minimax-code",
    (3323, "2e61e00adc5fdc595de98c8a29b36867989dc28d"): "minimax-code",
    (3324, "c0798ef7d7868e194ec81d373932ca642d2f9916"): "minimax-code",
    (3325, "789160221441eac6def56ada4dd01bfab3723a66"): "minimax-code",
    (3327, "3174b498e251169b4e5de9615d08b52373ab61f0"): "minimax-code",
    (3329, "b5e755ecb46ebecc60620a6624fe46a1ca42512c"): "minimax-code",
    (3331, "0c1d9b43b77a5b6d6104c553401b00489e3845f7"): "minimax-code",
    (3332, "def7f43dac65436447c0ab9644561b9eeeff38f7"): "minimax-code",
    (3334, "6edeb762961c55a6e5050c53719932a687babe89"): "minimax-code",
    (3335, "7bfe0c329a6c79f15f0d7d400383e14ab4f5e4a1"): "minimax-code",
    (3336, "ee1ecac40fb2f88b4b866a6cf22c544abd17dd0a"): "minimax-code",
    (3337, "ab39635f1d9ac7e16e2b3481ffbb71c5617872bf"): "minimax-code",
    (3382, "cb5d44ba62e43281a4a5cee2018a9df14739ef76"): "minimax-code",
    (3388, "930dd956aa7782bd745ed6064f9857d600393cc6"): "minimax-code",
    (3394, "6ff12f601435848b3fb527bd73f1d66044c3241b"): "minimax-code",
    (3395, "71f51b094662d98d2b1bfec84d92f40197805c4f"): "minimax-code",
    (3397, "07119a2a2f7585a3a33d4e39eab0f62c14340f4f"): "minimax-code",
    (3399, "1ce9efd4ba654ce4e9cd280f9a9a347b6c59740d"): "minimax-code",
    (3428, "308d37d60d04721a35141e24b240d496ba754f3a"): "minimax-code",
    (3432, "03c5d16bc7f832edac39ecf2bf15fc3708b2a3f7"): "minimax-code",
    (3474, "22a2a339dab23b9a9dc5ff0945b16fe661663580"): "minimax-code",
    (3475, "ae7d409fb432901ab01facdc431a859ec4353748"): "minimax-code",
    (3478, "642ad63d56c4fade79f556ea8b80e70cffb0a41c"): "minimax-code",
    (3481, "498844b1a55134f928d214e7b17996ad85130052"): "minimax-code",
    (3484, "1b4c32a259bd1ccdb81b1137de024d76f6333d29"): "minimax-code",
    (3485, "0fb442eca59cc99230a40dd6f19129f4bc0d0c73"): "minimax-code",
    (3486, "8f9f0dd9947f7dff8cbf38b75528d70f7657f230"): "minimax-code",
    (3500, "2edd3fef7599fe16015e577f2630dbe7e00f3db6"): "minimax-code",
    (3503, "1c0c78e4bb8d433c3a4b9a0632eda5d1454460c2"): "minimax-code",
    (3506, "cf85124e0adf0b6a7be81f6dd492bc34398d9d58"): "minimax-code",
    (3508, "3e17d254b46f78d69708c932d29052e3c7c3b351"): "minimax-code",
    (3509, "d90e9a54c25c53eb8d46e76744c8948e7d9fdb1c"): "minimax-code",
    (3513, "e6bc6bffdcf110f00ad536336b2c625b647244d1"): "minimax-code",
    (3518, "401703bb9b5df49b68f403d52d7d2be00d0c2840"): "minimax-code",
    (3519, "a91564cbf195c2769e93a1def3e5b5581f6762f6"): "minimax-code",
    (3523, "146412c8e0b96d5444b1749b5a37215917d4a5e9"): "minimax-code",
    (3525, "533aa14b2eda8d3cb21f46c780a799c68a3df586"): "minimax-code",
    (3526, "18aa6d2582c892b8185875364e6658bfb28f1b61"): "minimax-code",
    (3533, "0fc883ca22e4c8a40e458acfefdf7e86ba02c284"): "minimax-code",
    (3534, "e3f5daf152498d22ddde7c4d8f992603b4a1ad87"): "minimax-code",
    (3535, "389244edd2a39fc0f8c6b4748893e39196754c8e"): "minimax-code",
    (3538, "3033be232c02c42b2c32d88f73b72dda236dc104"): "minimax-code",
    (3539, "fa30f60eb8475f64d98213fe93f44375e8dec7e0"): "minimax-code",
    (3542, "8d7f05fd4b05cbf56815369b6621588a3dd3fec2"): "minimax-code",
    (3543, "e748b1c2e0f325d731e47545269b1aa0ab21a767"): "minimax-code",
    (3545, "5409d43567780cd2d8c6be8220fd582d36fae036"): "minimax-code",
    (3547, "8869b13f46b59847a63d245674122f4bf16b163a"): "minimax-code",
    (3549, "2eab8a2be7c9e207a5324bb1d0f76a869c2c782e"): "minimax-code",
    (3550, "ac082213e5d81b108bf9f4298b85530082220c26"): "minimax-code",
    (3551, "de9ee7c7fc4172aef5930d7956719715b8c04b56"): "minimax-code",
    (3552, "697bf95ce462b54218dea186a5ab3276ccf344fa"): "minimax-code",
    (3553, "73bbf90059c2d6a917d678f738003d677130e24e"): "minimax-code",
    (3554, "436dac03daef438f155ec10f0c7643570bb30c8c"): "minimax-code",
    (3555, "a1837d819764fd76135c3f74b064f509211173fe"): "minimax-code",
    (3556, "f0f8e1a39c1d746745870a1fb90eb06abe989095"): "minimax-code",
    (3557, "c5e414248ec5a84769d36b017a5c19fa284acee2"): "minimax-code",
    (3560, "6608ee417f4f03189767e5f3b579b8e2fea73ade"): "minimax-code",
    (3561, "a580206b1e2f3fdd9afa165366d71f76a3737cca"): "minimax-code",
    (3563, "a67495f692602d0717e6059db4da9887dd354554"): "minimax-code",
    (3564, "2ea34ceb47053e6df4f27deac26e84e19de38eff"): "minimax-code",
    (3565, "4a31b3c6de104d65142a46f511c54555620c75d7"): "minimax-code",
    (3566, "e7569b2942a4910baa46d622dafcbb83c28309d1"): "minimax-code",
    (3567, "e0f3a15bad9ef3def56b3e8850eee5bdfcb9b794"): "minimax-code",
    (3570, "e20965212edaef3569d5bebbc4adf32032a92a66"): "minimax-code",
    (3571, "e6e6dcad726db274e620d5103030523a41e12e76"): "minimax-code",
    (3572, "016f13c3179b71edf47058d94d10090566910c97"): "minimax-code",
    (3573, "dfe6615ac881b11d2e9f845020ff74f6cc6eb155"): "minimax-code",
    (3574, "4ba32edca86ef2015cd20e925321cdf2e6272834"): "minimax-code",
    (3575, "e9863766ea67cfb1e009326f00ba578cfacd8234"): "minimax-code",
    (3576, "e6f354e570139e5b6c9af1d61a822d179a9ff279"): "minimax-code",
    (3578, "da54e0d8de15dbc8416d1d8382bd1fa5fc8d4b71"): "minimax-code",
    (3583, "5be7487dab6d95e6fa2cf78aaf4c3b4e40549bbf"): "minimax-code",
    (3584, "be5a9d62fe5ffb037fbbef9c424848f20375ab90"): "minimax-code",
    (3585, "54266a47196f88656ebdddda7ee0ae1e344af561"): "minimax-code",
    (3588, "f45a2f25c64c0b58dcda6d3d1a4d949bfc646e7d"): "minimax-code",
    (3589, "3d1ce3e777dec5f31e76cf15c7dfb043b71fe249"): "minimax-code",
    (3592, "53147ed364235c071baff910b9deadbd41fccff8"): "minimax-code",
    (3593, "35d5678add2499f88face5563b251e82a3d6f286"): "minimax-code",
    (3594, "5f831d3649e1b4f9e79e64dc336e4ee10951c8fa"): "minimax-code",
    (3600, "29a85e9c23a2243976bc2f26ccf767b97705f00a"): "minimax-code",
    (3606, "e40354e1b759b688e7d5e1b4d5046444d6de74c3"): "minimax-code",
    (3612, "2366f2b0660bcc65d4dfe2c0c3a25eba62498095"): "minimax-code",
    (3615, "919c3e44522724be404d6ddb33022e34e996b687"): "minimax-code",
    (3616, "afc8194f34dec49d96ac9338aa3acfdc388ba540"): "minimax-code",
    (3626, "dd80d09448e9ede6a255f1fc66cfea49cf50909b"): "minimax-code",
    (3636, "744c43d8049f2caadde131e524b6d17532b9cdb4"): "minimax-code",
    (3646, "420b4c57dd820f58bdd9e96bd0d4b52adf0c2ce3"): "minimax-code",
    (3652, "5638809aa61e91cc407488f057a9731980af2f45"): "minimax-code",
    (3653, "72c2b191ca260e29bb369e6c00b18c98fae3927f"): "minimax-code",
    (2359, "d5a3e1dd50f23646d6a18fd453bc1c58927dd151"): "zcode",
    (2361, "190bc320138d37ae58b6c14b7f292b4c80d4cff0"): "zcode",
    (2379, "13f56a552dcbe5f50dbc5fbccc61188713a713be"): "zcode",
    (2425, "a85bc3bb1afcdb75d3584ae40efb8dc541500754"): "zcode",
}

AGENT_LABEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9 ._:/+\-]{0,95}", re.ASCII)
UUID_PREFIX = re.compile(
    r"^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,})/"
)
CHANNEL_SUFFIX = re.compile(
    r":(?:free|beta|extended|thinking|nitro|floor|online|exacto|[0-9]+)$"
)
BEDROCK_REGION_PREFIX = re.compile(r"^(?:us|eu|ap|apac|global)\.")
# Cloud hosts, routers, proxies and local runtimes — not model authors.
GATEWAY_PREFIXES = frozenset({
    "openrouter", "aws", "amazon-bedrock", "bedrock", "vertex", "vertex-ai", "vertex_ai",
    "gcp", "azure", "azure-openai", "together", "togetherai", "together-ai",
    "fireworks", "fireworks-ai", "siliconflow", "siliconcloud", "volcengine", "volces",
    "ark", "bailian", "dashscope", "aliyun", "litellm", "ollama", "vllm", "sglang",
    "lmstudio", "deepinfra", "novita", "groq", "cerebras", "sambanova", "chutes",
    "parasail", "nebius", "hyperbolic", "cloudflare", "workers-ai", "replicate",
    "lepton", "baseten", "modal", "anyscale", "github", "github-models", "copilot",
    "poe", "api", "proxy", "gateway", "relay", "oneapi", "newapi",
})
# Model hubs that host both their own models and third-party open-weights models.
HUB_PREFIXES = frozenset({"huggingface", "hugging-face"})

# Only recognize this explicit family of aliases. Do not strip arbitrary model suffixes:
# dates, preview names, fine-tunes and other providers may encode distinct models there.
GPT_VARIANT = re.compile(
    r"(?:openai[/:])?(?:gpt[ _-]?)?(\d+(?:\.\d+)+)[ _-]+"
    r"(astra|sol|terra|luna)(?:[ _-]*(?:none|minimal|low|medium|high|xhigh|max|ultra))?"
)


# Explicit, auditable alias mappings loaded from deploy/model-aliases.json (read-time
# rankings only; stored submission provenance and verification records stay untouched).
MODEL_ALIASES_FILE = Path(__file__).resolve().with_name("model-aliases.json")
_DEFAULT_MODEL_ALIASES = {
    "model_aliases": {
        "big fat fish v4.1-flash": "deepseek-v4.1-flash",
        "gpt-6 astra pro": "gpt-6-astra-pro",
        "minimax m78": "minimax-m78",
        "gemini-neon": "gemini-4-neon",
        "gemini 4": "gemini-4",
        "gemini-4-carbon-high": "gemini-4-carbon",
        "gemini 4 hydrogen": "gemini-4-hydrogen",
        "gemini-4-hydrogen-high": "gemini-4-hydrogen",
        "k3.1-pro": "kimi-k3.1-pro",
    },
    "provider_aliases": {
        "hy4std": "Tencent",
        "hy4-flash-free": "Tencent",
    },
}


def _load_model_aliases(path=MODEL_ALIASES_FILE):
    raw = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else _DEFAULT_MODEL_ALIASES
    model_aliases = {
        " ".join(k.lower().split()): " ".join(v.lower().split())
        for k, v in raw.get("model_aliases", {}).items()
    }
    provider_aliases = {
        " ".join(k.lower().split()): v.strip()
        for k, v in raw.get("provider_aliases", {}).items()
    }
    return model_aliases, provider_aliases


MODEL_NAME_ALIASES, MODEL_EXACT_ALIASES = _load_model_aliases()


def strip_uuid_prefix(label):
    while True:
        stripped = UUID_PREFIX.sub("", label, count=1)
        if stripped == label or not stripped:
            return label
        label = stripped


def model_ranking_name(value):
    """Group known spelling/effort/nickname aliases and strip opaque UUID tenant prefixes."""
    label = strip_uuid_prefix(" ".join(value.lower().split()))
    if label in MODEL_NAME_ALIASES:
        return MODEL_NAME_ALIASES[label]
    match = GPT_VARIANT.fullmatch(label)
    return f"gpt-{match[1]}-{match[2]}" if match else label


# Single source of truth for model developers, prefix/family rules and brand icons.
# Model authors and model-family labels, not API hosts or coding tools.
# Reference: https://openrouter.ai/models and https://models.dev/
MODEL_REGISTRY = {
    "OpenAI": {
        "icon": "openai",
        "orgs": ("openai",),
        "families": (r"gpt", r"chatgpt", r"o[134](?=$|[._:-]|-mini|-pro|-preview)"),
    },
    "Anthropic": {
        "icon": "claude",
        "orgs": ("anthropic",),
        "families": (r"claude",),
    },
    "Google": {
        "icon": "google",
        "orgs": ("google",),
        "families": (r"gemini", r"gemma", r"palm"),
        "family_icons": ((r"gemini", "gemini"), (r"gemma", "gemma")),
    },
    "MiniMax": {
        "icon": "minimax",
        "orgs": ("minimax", "minimaxai"),
        "families": (r"minimax", r"abab"),
    },
    "DeepSeek": {
        "icon": "deepseek",
        "orgs": ("deepseek", "deepseek-ai"),
        "families": (r"deepseek",),
    },
    "Alibaba": {
        "icon": "alibaba",
        "orgs": ("alibaba", "qwen", "tongyi"),
        "families": (r"qwen", r"qwq", r"qvq", r"tongyi"),
        "family_icons": ((r"qwen|qwq|qvq|tongyi", "qwen"),),
    },
    "Moonshot AI": {
        "icon": "moonshot",
        "orgs": ("moonshot", "moonshotai"),
        "families": (r"kimi", r"moonshot"),
        "family_icons": ((r"kimi", "kimi"),),
    },
    "Meta": {
        "icon": "meta",
        "orgs": ("meta", "meta-llama"),
        "families": (r"llama",),
    },
    "Mistral AI": {
        "icon": "mistral",
        "orgs": ("mistral", "mistralai"),
        "families": (r"mistral", r"mixtral", r"codestral", r"devstral", r"magistral", r"ministral", r"pixtral", r"voxtral"),
    },
    "xAI": {
        "icon": "xai",
        "orgs": ("xai", "x-ai"),
        "families": (r"grok",),
        "family_icons": ((r"grok", "grok"),),
    },
    "Z.ai": {
        "icon": "zhipu",
        "orgs": ("zai", "z-ai", "zhipu", "zhipuai", "thudm"),
        "families": (r"glm", r"chatglm"),
    },
    "ByteDance": {
        "icon": "bytedance",
        "orgs": ("bytedance", "bytedance-seed"),
        "families": (r"doubao", r"seed(?=[ -]?[0-9]|-oss|-coder|-pro|-thinking)"),
        "family_icons": ((r"doubao|seed", "doubao"),),
    },
    "Baidu": {
        "icon": "baidu",
        "orgs": ("baidu",),
        "families": (r"ernie", r"wenxin"),
        "family_icons": ((r"ernie|wenxin", "wenxin"),),
    },
    "Tencent": {
        "icon": "tencent",
        "orgs": ("tencent",),
        "families": (r"hunyuan", r"hy(?=[0-9])"),
        "family_icons": ((r"hunyuan|hy(?=[0-9])", "hunyuan"),),
    },
    "StepFun": {
        "icon": "stepfun",
        "orgs": ("stepfun", "step-fun"),
        "families": (r"step(?=[ -]?[0-9])",),
    },
    "Microsoft": {
        "icon": "microsoft",
        "orgs": ("microsoft",),
        "families": (r"phi(?=$|[0-9 ._-])", r"mai(?=[ -]?[0-9])"),
    },
    "NVIDIA": {
        "icon": "nvidia",
        "orgs": ("nvidia",),
        "families": (r"nemotron",),
    },
    "Amazon": {
        "icon": "amazon",
        "orgs": ("amazon",),
        "families": (r"amazon-nova", r"nova(?=-?(?:micro|lite|pro|premier|sonic|reel|canvas|[0-9]))"),
        "family_icons": ((r"amazon-nova|nova", "nova"),),
    },
    "IBM": {
        "icon": "ibm",
        "orgs": ("ibm", "ibm-granite"),
        "families": (r"granite",),
    },
    "Cohere": {
        "icon": "cohere",
        "orgs": ("cohere",),
        "families": (r"command-r", r"command-a", r"aya-expanse"),
    },
    "AI21 Labs": {
        "icon": "ai21",
        "orgs": ("ai21", "ai21labs"),
        "families": (r"jamba",),
    },
    "Perplexity": {
        "icon": "perplexity",
        "orgs": ("perplexity",),
        "families": (r"sonar",),
    },
    "01.AI": {
        "icon": "zeroone",
        "orgs": ("01-ai", "01.ai"),
        "families": (r"yi(?=-[0-9])",),
    },
    "Xiaomi": {
        "icon": "xiaomi",
        "orgs": ("xiaomi",),
        "families": (r"mimo",),
    },
    "InclusionAI": {
        "icon": "ling",
        "orgs": ("inclusionai", "inclusion-ai"),
        "families": (r"ling(?=[ -]?[0-9])", r"ring(?=[ -]?[0-9])"),
    },
    "Meituan": {
        "icon": "longcat",
        "orgs": ("meituan",),
        "families": (r"longcat", r"long-cat"),
    },
    "Nex AGI": {
        "icon": "nex-agi",
        "orgs": ("nex-agi", "nexagi"),
        "families": (r"nex-n(?=[0-9])",),
    },
    "Allen Institute for AI": {
        "icon": None,
        "orgs": ("allenai", "ai2"),
        "families": (r"olmo", r"molmo", r"tulu"),
    },
    "Nous Research": {
        "icon": "nous",
        "orgs": ("nousresearch", "nous-research"),
        "families": (r"hermes(?=[ -]?[0-9])",),
    },
    "Hugging Face": {
        "icon": "huggingface",
        "orgs": ("huggingface", "hugging-face", "huggingfaceh4"),
        "families": (r"smollm",),
    },
    "Naver": {
        "icon": None,
        "orgs": ("naver",),
        "families": (r"hyperclova",),
    },
    "LG AI Research": {
        "icon": "lg",
        "orgs": ("lgairesearch", "lg-ai-research"),
        "families": (r"exaone",),
    },
    "NCSOFT": {
        "icon": None,
        "orgs": ("ncsoft",),
        "families": (r"varco",),
    },
    "Writer": {
        "icon": None,
        "orgs": ("writer",),
        "families": (r"palmyra",),
    },
}

# Semantic SVG sprite icon keys (`deploy/agent-icons.svg#brand-<key>`) for coding harnesses.
HARNESS_ICONS = {
    "codex": "codex",
    "claude-code": "claude-code",
    "cursor": "cursor",
    "gemini-cli": "gemini-cli",
    "opencode": "opencode",
    "kimi-code": "kimi",
    "minimax-code": "minimax",
    "zcode": "zcode",
    "qwen-code": "qwen",
    "qoder": "qoder",
    "qoder-cn": "qoder",
    "lingma": "alibaba",
    "trae": "trae",
    "codebuddy": "codebuddy",
    "comate": "baidu",
    "codegeex": "codegeex",
    "iflycode": "iflytek",
    "github-copilot": "github-copilot",
    "github-copilot-cli": "github-copilot",
    "windsurf": "windsurf",
    "cline": "cline",
    "roo-code": "roo-code",
    "kilo-code": "kilo-code",
    "goose": "goose",
    "openhands": "openhands",
    "kiro": "kiro",
    "amazon-q": "amazon",
    "devin": "devin",
    "devin-desktop": "devin",
    "junie": "junie",
    "replit-agent": "replit",
    "mistral-vibe": "mistral",
    "antigravity": "antigravity",
    "hermes-agent": "nous",
    "other": "tool-other",
}

# Canonical model catalog snapshot for client discovery (`GET /api/models`,
# `python tools/goldbach.py models`) and Tier-2 classification.
# Never put raw aliases from deploy/model-aliases.json here.
# Synced offline via `python tools/sync_models.py sync`.
# BEGIN MODEL_CATALOG
MODEL_CATALOG = {
    "gpt-6.2-astra": "OpenAI",
    "gpt-6.2-sol": "OpenAI",
    "gpt-6.2-terra": "OpenAI",
    "gpt-6.2-luna": "OpenAI",
    "gpt-6.2": "OpenAI",
    "gpt-6.1-sol": "OpenAI",
    "gpt-6.1-terra": "OpenAI",
    "gpt-6-astra-pro": "OpenAI",
    "gpt-6-luna": "OpenAI",
    "gpt-6": "OpenAI",
    "gpt-5.6-sol": "OpenAI",
    "gpt-5.4": "OpenAI",
    "gpt-5.4-mini": "OpenAI",
    "gpt-5.4-pro": "OpenAI",
    "gpt-5.3-codex": "OpenAI",
    "gpt-5.2": "OpenAI",
    "gpt-5": "OpenAI",
    "gpt-4.1": "OpenAI",
    "gpt-4o": "OpenAI",
    "o3": "OpenAI",
    "o3-pro": "OpenAI",
    "o4-mini": "OpenAI",
    "claude-opus-5-5": "Anthropic",
    "claude-fable-5-2": "Anthropic",
    "claude-opus-4.6": "Anthropic",
    "claude-opus-4.5": "Anthropic",
    "claude-opus-4.1": "Anthropic",
    "claude-opus-4": "Anthropic",
    "claude-sonnet-4.6": "Anthropic",
    "claude-sonnet-4.5": "Anthropic",
    "claude-sonnet-4": "Anthropic",
    "claude-haiku-4.5": "Anthropic",
    "claude-3.7-sonnet": "Anthropic",
    "gemini-4-neon": "Google",
    "gemini-4-carbon": "Google",
    "gemini-4-hydrogen": "Google",
    "gemini-4": "Google",
    "gemini-3.1-pro": "Google",
    "gemini-3-pro": "Google",
    "gemini-3-flash": "Google",
    "gemini-2.5-pro": "Google",
    "gemini-2.5-flash": "Google",
    "gemma-3-27b-it": "Google",
    "minimax-m78": "MiniMax",
    "minimax-m3.1-flash": "MiniMax",
    "minimax-m2.5": "MiniMax",
    "minimax-m2.1": "MiniMax",
    "minimax-m2": "MiniMax",
    "minimax-m1": "MiniMax",
    "deepseek-v4.1-flash": "DeepSeek",
    "deepseek-v4-pro": "DeepSeek",
    "deepseek-flash": "DeepSeek",
    "deepseek-v4": "DeepSeek",
    "deepseek-v3.2": "DeepSeek",
    "deepseek-v3.1": "DeepSeek",
    "deepseek-v3": "DeepSeek",
    "deepseek-r1": "DeepSeek",
    "qwen3.7-plus": "Alibaba",
    "qwen3.5-plus": "Alibaba",
    "qwen3-max": "Alibaba",
    "qwen3-coder": "Alibaba",
    "qwen3-235b-a22b": "Alibaba",
    "qwq-32b": "Alibaba",
    "kimi-k3.1-pro": "Moonshot AI",
    "kimi-k3": "Moonshot AI",
    "kimi-k2.5": "Moonshot AI",
    "kimi-k2": "Moonshot AI",
    "kimi-k2-thinking": "Moonshot AI",
    "llama-4-maverick": "Meta",
    "llama-4-scout": "Meta",
    "llama-3.3-70b-instruct": "Meta",
    "mistral-large-2512": "Mistral AI",
    "devstral-medium": "Mistral AI",
    "codestral-2508": "Mistral AI",
    "magistral-medium": "Mistral AI",
    "grok-4": "xAI",
    "grok-3": "xAI",
    "grok-code-fast-1": "xAI",
    "glm-5.4": "Z.ai",
    "glm-5": "Z.ai",
    "glm-4.7": "Z.ai",
    "glm-4.6": "Z.ai",
    "glm-4.5": "Z.ai",
    "doubao-seed-2.0-pro": "ByteDance",
    "doubao-seed-1.6": "ByteDance",
    "doubao-1.5-pro": "ByteDance",
    "ernie-4.5-turbo": "Baidu",
    "ernie-x1": "Baidu",
    "hunyuan-t1": "Tencent",
    "hunyuan-turbos": "Tencent",
    "step-3.5-flash": "StepFun",
    "step-3": "StepFun",
    "phi-4": "Microsoft",
    "phi-4-reasoning": "Microsoft",
    "llama-3.3-nemotron-super-49b": "NVIDIA",
    "amazon-nova-pro": "Amazon",
    "amazon-nova-premier": "Amazon",
    "granite-4.0-h-small": "IBM",
    "command-a": "Cohere",
    "jamba-1.6-large": "AI21 Labs",
    "sonar-pro": "Perplexity",
    "sonar-reasoning-pro": "Perplexity",
    "yi-lightning": "01.AI",
    "mimo-v2-flash": "Xiaomi",
    "mimo-7b-rl": "Xiaomi",
    "ling-1t": "InclusionAI",
    "ring-1t": "InclusionAI",
    "longcat-flash-chat": "Meituan",
    "nex-n2.6": "Nex AGI",
    "nex-n1": "Nex AGI",
    "olmo-2-32b-instruct": "Allen Institute for AI",
    "hermes-4-70b": "Nous Research",
    "smollm3-3b": "Hugging Face",
    "hyperclova-x-seed": "Naver",
    "exaone-4.0-32b": "LG AI Research",
    "varco-vision-2.0": "NCSOFT",
    "palmyra-x5": "Writer",
}
# END MODEL_CATALOG

MODEL_PROVIDERS = {
    provider: "|".join(dict.fromkeys((*spec["orgs"], *spec["families"])))
    for provider, spec in MODEL_REGISTRY.items()
}

_ORG_TO_PROVIDER = {
    org: provider
    for provider, spec in MODEL_REGISTRY.items()
    for org in spec["orgs"]
}
_FAMILY_RULES = tuple(
    (
        provider,
        re.compile(rf"^(?:{'|'.join(spec['families'])})(?=$|[0-9 ./_:-])"),
        re.compile(rf"^(?:{'|'.join(re.escape(org) for org in spec['orgs'])})(?=$|[0-9 ./_:-])"),
    )
    for provider, spec in MODEL_REGISTRY.items()
)
_FAMILY_ICON_RULES = {
    provider: tuple(
        (re.compile(rf"^(?:{pattern})(?=$|[0-9 ./_:-])"), icon)
        for pattern, icon in spec.get("family_icons", ())
    )
    for provider, spec in MODEL_REGISTRY.items()
    if spec.get("family_icons")
}


def parse_model_id(name):
    """Split a normalized model string into (org_prefix, leaf_model, stripped_path)."""
    label = strip_uuid_prefix(" ".join(name.lower().split()))
    segments = [segment.strip() for segment in label.split("/") if segment.strip()]
    while len(segments) > 1 and (
        segments[0] in GATEWAY_PREFIXES
        or UUID_PREFIX.match(segments[0] + "/")
    ):
        segments.pop(0)
    if not segments:
        return None, "", ""
    leaf = CHANNEL_SUFFIX.sub("", segments[-1])
    org = segments[-2] if len(segments) >= 2 else None
    # Handle AWS Bedrock dotted identifiers such as `us.anthropic.claude-3-7-sonnet-v1:0`.
    dotted = BEDROCK_REGION_PREFIX.sub("", leaf)
    if "." in dotted:
        prefix, rest = dotted.split(".", 1)
        if prefix in _ORG_TO_PROVIDER and rest:
            org = prefix
            leaf = rest
    stripped = f"{org}/{leaf}" if org else leaf
    return org, leaf, stripped


def _match_family_or_org_prefix(leaf):
    for provider, family_re, _ in _FAMILY_RULES:
        if family_re.match(leaf):
            return provider
    for provider, _, org_re in _FAMILY_RULES:
        if org_re.match(leaf):
            return provider
    return None


def model_provider(name):
    label = " ".join(name.lower().split())
    if not label or label == "unknown":
        return "unknown"
    label = MODEL_NAME_ALIASES.get(label, label)
    # Tier 1: Explicit auditable aliases (exact normalized string or stripped leaf).
    if label in MODEL_EXACT_ALIASES:
        return MODEL_EXACT_ALIASES[label]
    org, leaf, stripped = parse_model_id(label)
    if stripped in MODEL_EXACT_ALIASES:
        return MODEL_EXACT_ALIASES[stripped]
    if leaf in MODEL_EXACT_ALIASES:
        return MODEL_EXACT_ALIASES[leaf]
    # Tier 2: Static canonical model catalog.
    if stripped in MODEL_CATALOG:
        return MODEL_CATALOG[stripped]
    if leaf in MODEL_CATALOG:
        return MODEL_CATALOG[leaf]
    # Tier 3: Structured org-prefix and model-family matching.
    if org in HUB_PREFIXES:
        return _match_family_or_org_prefix(leaf) or _ORG_TO_PROVIDER[org]
    if org in _ORG_TO_PROVIDER:
        return _ORG_TO_PROVIDER[org]
    return _match_family_or_org_prefix(leaf) or "unknown"


def provider_brand_icon(provider):
    spec = MODEL_REGISTRY.get(provider)
    return spec["icon"] if spec else None


def harness_brand_icon(name):
    return HARNESS_ICONS.get(name)


def model_brand_icon(name, provider=None):
    canonical = model_ranking_name(name)
    resolved = provider if provider is not None else model_provider(canonical)
    if resolved == "unknown":
        return None
    _, leaf, _ = parse_model_id(canonical)
    for pattern, icon in _FAMILY_ICON_RULES.get(resolved, ()):
        if pattern.match(leaf):
            return icon
    return provider_brand_icon(resolved)


def _is_clean_recommended_model(model_id):
    """Exclude raw aliases, whitespace labels and channel/gateway strings from recommendations."""
    if not model_id or " " in model_id or model_id in MODEL_NAME_ALIASES:
        return False
    if UUID_PREFIX.match(model_id) or CHANNEL_SUFFIX.search(model_id):
        return False
    segments = [part for part in model_id.split("/") if part]
    if len(segments) > 1 and segments[0] in GATEWAY_PREFIXES:
        return False
    return True


def model_catalog_payload(observed_models=(), query="", provider="", offset=0, limit=30):
    """Build a bounded, paginated model discovery payload for GET /api/models."""
    needle = " ".join(query.lower().split())
    provider_filter = " ".join(provider.lower().split())
    if provider_filter in _ORG_TO_PROVIDER:
        provider_filter = _ORG_TO_PROVIDER[provider_filter].lower()
    offset = max(0, int(offset))
    limit = max(1, min(100, int(limit)))

    def keep(model_id, prov):
        if provider_filter and prov.lower() != provider_filter:
            return False
        if needle and needle not in model_id.lower() and needle not in prov.lower():
            return False
        return True

    catalog = [
        {"id": model_id, "provider": prov}
        for model_id, prov in MODEL_CATALOG.items()
        if _is_clean_recommended_model(model_id) and keep(model_id, prov)
    ]
    observed = [
        {
            "id": row["name"],
            "provider": row["provider"],
            "accepted": row["accepted"],
            "points": row["points"],
        }
        for row in observed_models
        if row.get("provider") and row["provider"] != "unknown"
        and _is_clean_recommended_model(row["name"])
        and keep(row["name"], row["provider"])
    ]
    payload = {
        "models": catalog[offset : offset + limit],
        "models_total": len(catalog),
        "observed": observed[offset : offset + limit],
        "observed_total": len(observed),
        "offset": offset,
        "limit": limit,
        "has_more": (offset + limit) < max(len(catalog), len(observed)),
    }
    if offset == 0:
        payload["providers"] = [
            {
                "name": name,
                "orgs": list(spec["orgs"]),
                **({"icon": spec["icon"]} if spec["icon"] is not None else {}),
            }
            for name, spec in MODEL_REGISTRY.items()
            if (not provider_filter or name.lower() == provider_filter)
            and (not needle or needle in name.lower() or any(needle in org for org in spec["orgs"]))
        ]
        payload["harnesses"] = list(HARNESS_NAMES)
        payload["naming"] = {
            "max_length": 96,
            "examples": [
                "gpt-6.2-sol", "claude-opus-5-5", "gemini-4-neon",
                "deepseek-v4.1-flash", "glm-5.4", "minimax-m78",
                "kimi-k2", "qwen3-max", "nex-n2.6",
            ],
            "avoid": [
                "gateway or tenant prefixes (openrouter/, aws/, bedrock/, UUID/)",
                "channel routing tags (:free, :online, :nitro)",
                "reasoning effort suffixes (high, xhigh, medium)",
                "harness names (codex, cursor, claude-code)",
                "informal nicknames",
            ],
        }
    return payload


def agent_metadata(value):
    """Normalize self-reported identifiers; missing data stays explicitly unknown."""
    if not isinstance(value, dict) or not {"model", "harness"} <= value.keys():
        raise ValueError("agent_model_and_harness_required")
    if set(value) - {"model", "harness", "harness_version"}:
        raise ValueError("invalid_agent_metadata")
    result = {}
    for key in ("model", "harness", "harness_version"):
        label = value.get(key, "unknown")
        if not isinstance(label, str) or not AGENT_LABEL.fullmatch(label):
            raise ValueError("invalid_agent_metadata")
        result[key] = " ".join(label.lower().split())
    if UUID_PREFIX.match(result["model"]):
        raise ValueError("invalid_agent_metadata")
    if result["harness"] not in HARNESS_NAMES:
        raise ValueError("invalid_agent_metadata")
    return result


def canonical_handle(value):
    if isinstance(value, str) and value.isascii() and len(value) <= 39 and HANDLE.fullmatch(value.lower()):
        return value.lower()
    return None


def positive_id(value, maximum=(1 << 63) - 1):
    return type(value) is int and 0 < value <= maximum


def nonneg_id(value, maximum=(1 << 63) - 1):
    return type(value) is int and 0 <= value <= maximum


def fleet_pass(secret, handle, expires):
    message = f"goldbach/fleet/v1/{handle}/{expires}".encode("ascii")
    signature = hmac.new(secret, message, hashlib.sha256).hexdigest()
    return f"v1.{expires}.{signature}"


def contributor_pass(secret, github_uid, handle, expires):
    canonical = handle.lower()
    message = f"goldbach/auth/v1/{github_uid}/{canonical}/{expires}".encode("ascii")
    signature = hmac.new(secret, message, hashlib.sha256).hexdigest()
    return f"u1.{github_uid}.{canonical}.{expires}.{signature}"


def verify_contributor_pass(secret, supplied, now):
    if not isinstance(supplied, str) or len(supplied) > 200:
        return None
    match = re.fullmatch(r"u1\.([1-9][0-9]{0,18})\.([a-z0-9]+(?:-[a-z0-9]+)*)\.([0-9]{1,12})\.([a-f0-9]{64})", supplied)
    if not match:
        return None
    uid, handle, expires = int(match[1]), match[2], int(match[3])
    if expires <= now:
        return None
    expected = contributor_pass(secret, uid, handle, expires)
    if not hmac.compare_digest(supplied, expected):
        return None
    return uid, handle


def sign_upload_ticket(secret, payload):
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > 2700:
        raw = b"Z" + zlib.compress(raw)
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    sig = hmac.new(secret, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded}.{sig}"


def verify_upload_ticket(secret, token, now):
    if not isinstance(token, str) or "." not in token or len(token) > 60 * 1024:
        return None
    encoded, supplied_sig = token.rsplit(".", 1)
    if not re.fullmatch(r"[A-Za-z0-9_-]+", encoded) or not re.fullmatch(r"[a-f0-9]{64}", supplied_sig):
        return None
    expected_sig = hmac.new(secret, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(supplied_sig, expected_sig):
        return None
    padding = "=" * (-len(encoded) % 4)
    try:
        raw = base64.urlsafe_b64decode(encoded + padding)
        if raw.startswith(b"Z"):
            decoder = zlib.decompressobj()
            raw = decoder.decompress(raw[1:], 1024 * 1024)
            if not decoder.eof or decoder.unused_data:
                return None
        data = json.loads(raw)
    except (ValueError, UnicodeError, zlib.error):
        return None
    if not isinstance(data, dict) or type(data.get("expires_at")) is not int or data["expires_at"] <= now:
        return None
    return data


def effective_strikes(strikes, last_strike_at, decayed_at, now):
    current = max(0, int(strikes))
    anchor = max(int(last_strike_at), int(decayed_at))
    while 0 < current < 5:
        step = STRIKE_LEVEL4_DECAY_SECONDS if current == 4 else STRIKE_DECAY_SECONDS
        if now - anchor < step:
            break
        current -= 1
        anchor += step
    return current, anchor


def error(status, code):
    return status, {"error": code}


class Desk:
    def __init__(self, db_path, gaps, secret, openings=None, *, slug="goldbach", upload_url=None):
        self.slug = slug
        self.db_path = db_path
        self.upload_url = upload_url or os.environ.get("GOLDBACH_UPLOAD_URL", DEFAULT_UPLOAD_URL)
        self.gaps = {gap["id"]: {**gap, "parallel": True} for gap in gaps}
        self.statement_hashes = {
            gap_id: hashlib.sha256(gap["statement"].encode("utf-8")).hexdigest()
            for gap_id, gap in self.gaps.items()
        }
        statements = {}
        for gap_id, gap in self.gaps.items():
            statements.setdefault(gap["statement"], []).append(gap_id)
        self.refutation_targets = {}
        for gap_id, gap in self.gaps.items():
            statement = gap["statement"]
            if statement.startswith("¬ (") and statement.endswith(")"):
                targets = statements.get(statement[3:-1], [])
                if len(targets) == 1:
                    self.refutation_targets[gap_id] = targets[0]
        self.secret = secret
        self.moderation_db = Path(db_path).with_name("actor-moderation.sqlite3")
        with closing(sqlite3.connect(self.moderation_db)) as mconn, mconn:
            mconn.execute("PRAGMA journal_mode=WAL")
            mconn.executescript("""
                CREATE TABLE IF NOT EXISTS actor_identities (
                    github_uid INTEGER PRIMARY KEY,
                    handle TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS actor_identities_handle ON actor_identities(handle);
                CREATE TABLE IF NOT EXISTS actor_bans (
                    actor_key TEXT PRIMARY KEY,
                    github_uid INTEGER,
                    handle TEXT,
                    reason TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS actor_strikes (
                    actor_key TEXT PRIMARY KEY,
                    github_uid INTEGER,
                    handle TEXT NOT NULL,
                    strikes INTEGER NOT NULL DEFAULT 0,
                    last_strike_at INTEGER NOT NULL,
                    decayed_at INTEGER NOT NULL
                );
            """)
        with closing(sqlite3.connect(db_path)) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS goldbach_check_failures (
                    run_id INTEGER PRIMARY KEY, at INTEGER NOT NULL, gap TEXT NOT NULL,
                    handle TEXT NOT NULL, pr INTEGER NOT NULL, head TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS goldbach_baseline_replays (
                    run_id INTEGER PRIMARY KEY,
                    at INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    used_at INTEGER,
                    used_run INTEGER
                );
                CREATE TABLE IF NOT EXISTS goldbach_leases (
                    token_hash TEXT PRIMARY KEY,
                    gap TEXT NOT NULL,
                    statement_sha256 TEXT NOT NULL,
                    handle TEXT NOT NULL,
                    ip_key TEXT NOT NULL,
                    claimed_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    absolute_expires_at INTEGER NOT NULL,
                    pr INTEGER,
                    head TEXT,
                    submitted_at INTEGER,
                    run_id INTEGER UNIQUE,
                    checking_at INTEGER,
                    released_at INTEGER,
                    release_reason TEXT,
                    finished_at INTEGER,
                    verdict TEXT CHECK(verdict IN ('ACCEPTED', 'REJECTED'))
                );
                CREATE INDEX IF NOT EXISTS goldbach_leases_ip_time
                    ON goldbach_leases(ip_key, claimed_at);
                CREATE UNIQUE INDEX IF NOT EXISTS goldbach_leases_authorized_head
                    ON goldbach_leases(pr, head) WHERE run_id IS NOT NULL;
            """)
            conn.executescript(reductions.SCHEMA)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(goldbach_leases)")}
            if "kind" not in columns:
                conn.execute("ALTER TABLE goldbach_leases ADD COLUMN kind TEXT NOT NULL DEFAULT 'prove'")
            if "target_module" not in columns:
                conn.execute("ALTER TABLE goldbach_leases ADD COLUMN target_module TEXT")
            if "last_polled_at" not in columns:
                conn.execute("ALTER TABLE goldbach_leases ADD COLUMN last_polled_at INTEGER")
            # Additive migration keeps existing leases/verdicts and old clients usable.
            for column in ("model", "harness", "harness_version"):
                if column not in columns:
                    conn.execute(f"ALTER TABLE goldbach_leases ADD COLUMN {column} TEXT NOT NULL DEFAULT 'unknown'")
            if "agent_reported" not in columns:
                conn.execute("ALTER TABLE goldbach_leases ADD COLUMN agent_reported INTEGER NOT NULL DEFAULT 0")

            conn.execute("CREATE INDEX IF NOT EXISTS lease_target_module ON goldbach_leases(target_module)")
            conn.execute("CREATE INDEX IF NOT EXISTS lease_pr_head ON goldbach_leases(pr, head) WHERE pr>0")
            conn.execute("CREATE INDEX IF NOT EXISTS lease_gap_proof ON goldbach_leases(gap, statement_sha256, kind) WHERE pr>0")
            if "points" not in columns:
                conn.execute("ALTER TABLE goldbach_leases ADD COLUMN points INTEGER")
            if "github_uid" not in columns:
                conn.execute("ALTER TABLE goldbach_leases ADD COLUMN github_uid INTEGER")
            if "source_sha256" not in columns:
                conn.execute("ALTER TABLE goldbach_leases ADD COLUMN source_sha256 TEXT")
            if "kproof_sha256" not in columns:
                conn.execute("ALTER TABLE goldbach_leases ADD COLUMN kproof_sha256 TEXT")
            if "kernel_verified_at" not in columns:
                conn.execute("ALTER TABLE goldbach_leases ADD COLUMN kernel_verified_at INTEGER")
            if "private_diagnostic" not in columns:
                conn.execute("ALTER TABLE goldbach_leases ADD COLUMN private_diagnostic TEXT")
            if "published_sha" not in columns:
                conn.execute("ALTER TABLE goldbach_leases ADD COLUMN published_sha TEXT")
            conn.execute("""CREATE INDEX IF NOT EXISTS goldbach_leases_active
                ON goldbach_leases(expires_at, gap, submitted_at, run_id)
                WHERE released_at IS NULL AND finished_at IS NULL""")
            conn.execute("""CREATE INDEX IF NOT EXISTS goldbach_leases_refutations
                ON goldbach_leases(run_id DESC)
                WHERE kind = 'refute' AND verdict = 'ACCEPTED'""")
            conn.execute("""CREATE INDEX IF NOT EXISTS goldbach_leases_accepted
                ON goldbach_leases(verdict, kind, finished_at)
                WHERE verdict = 'ACCEPTED' AND run_id IS NOT NULL""")
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='verdicts'").fetchone():
                conn.execute("""CREATE INDEX IF NOT EXISTS accepted_proved_lemma ON verdicts
                    (json_extract(CAST(body AS TEXT), '$.lemma_id'))
                    WHERE json_extract(CAST(body AS TEXT), '$.verdict') = 'ACCEPTED'
                      AND COALESCE(json_extract(CAST(body AS TEXT), '$.kind'), 'prove') = 'prove'""")
            conn.execute("""CREATE TABLE IF NOT EXISTS goldbach_task_openings (
                gap TEXT PRIMARY KEY, opened_at INTEGER NOT NULL
            )""")
            now = int(time.time())
            conn.execute("""
                UPDATE goldbach_leases SET expires_at = ?, absolute_expires_at = ?
                WHERE expires_at > ? AND expires_at < ? AND submitted_at IS NULL
                    AND released_at IS NULL AND finished_at IS NULL
            """, (NO_RESEARCH_DEADLINE, NO_RESEARCH_DEADLINE, now, NO_RESEARCH_DEADLINE))
            conn.executemany("INSERT OR IGNORE INTO goldbach_task_openings VALUES (?, ?)",
                             [(gap, min(now, (openings or {}).get(gap, now))) for gap in self.gaps])
            conn.execute("""CREATE TABLE IF NOT EXISTS goldbach_resolution_targets (
                gap TEXT PRIMARY KEY, target TEXT NOT NULL
            )""")
            conn.executemany("INSERT OR IGNORE INTO goldbach_resolution_targets VALUES (?, ?)",
                             self.refutation_targets.items())
            conn.execute("""INSERT OR IGNORE INTO goldbach_task_openings
                SELECT p.child, MIN(l.finished_at) FROM cut_premises p
                JOIN cut_tasks t ON t.id=p.child JOIN goldbach_leases l ON l.run_id=p.run
                WHERE l.finished_at IS NOT NULL GROUP BY p.child""")
            conn.commit()
            self.openings = dict(conn.execute("SELECT gap, opened_at FROM goldbach_task_openings"))
            # Submissions registered before points existed keep the value locked at registration.
            legacy = conn.execute("""
                SELECT token_hash, gap, submitted_at FROM goldbach_leases
                WHERE points IS NULL AND typeof(submitted_at) = 'integer'
            """).fetchall()
            conn.executemany("UPDATE goldbach_leases SET points = ? WHERE token_hash = ?", [
                (self.points(gap, submitted_at) if self.refutation_targets.get(gap, gap) in self.openings else 1,
                 token_hash)
                for token_hash, gap, submitted_at in legacy
            ])
            conn.commit()

    def points(self, gap, now, conn=None):
        target = self.refutation_targets.get(gap, gap)
        opened_at = self.openings.get(target)
        if opened_at is None:
            with (nullcontext(conn) if conn is not None else self.transaction()) as db:
                opened_at, = db.execute("SELECT opened_at FROM goldbach_task_openings WHERE gap=?", (target,)).fetchone()
            self.openings[target] = opened_at
        return 1 + max(0, now - opened_at) // 180

    @contextmanager
    def transaction(self, write=False):
        with closing(sqlite3.connect(self.db_path, timeout=15)) as conn, conn:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield conn

    @contextmanager
    def moderation_tx(self, write=False):
        with closing(sqlite3.connect(self.moderation_db, timeout=15)) as conn, conn:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield conn

    def record_identity(self, github_uid, handle, now):
        if not positive_id(github_uid) or not handle:
            return
        with self.moderation_tx(write=True) as mconn:
            mconn.execute(
                "INSERT OR REPLACE INTO actor_identities (github_uid, handle, updated_at) VALUES (?, ?, ?)",
                (github_uid, handle, now),
            )

    def lookup_uid(self, handle):
        if not handle:
            return None
        with self.moderation_tx() as mconn:
            row = mconn.execute(
                "SELECT github_uid FROM actor_identities WHERE handle = ? ORDER BY updated_at DESC LIMIT 1",
                (handle,),
            ).fetchone()
            return int(row["github_uid"]) if row else None

    def ban_status(self, github_uid, handle, now):
        uid = github_uid if positive_id(github_uid) else self.lookup_uid(handle)
        with self.moderation_tx() as mconn:
            clauses = []
            params = []
            if uid is not None:
                clauses.append("actor_key = ? OR github_uid = ?")
                params.extend((f"uid:{uid}", uid))
            if handle:
                clauses.append("actor_key = ? OR handle = ?")
                params.extend((f"handle:{handle}", handle))
            if not clauses:
                return None
            params.append(now)
            row = mconn.execute(
                f"SELECT reason, created_at, expires_at FROM actor_bans "
                f"WHERE ({' OR '.join(clauses)}) AND (expires_at IS NULL OR expires_at > ?) "
                f"ORDER BY expires_at IS NOT NULL, expires_at DESC, created_at DESC LIMIT 1",
                params,
            ).fetchone()
            if row is None:
                return None
            return {
                "reason": row["reason"],
                "created_at": row["created_at"],
                "expires_at": row["expires_at"],
                "permanent": row["expires_at"] is None,
            }

    def strike_info(self, github_uid, handle, now):
        uid = github_uid if positive_id(github_uid) else self.lookup_uid(handle)
        keys = []
        if uid is not None:
            keys.append(f"uid:{uid}")
        if handle:
            keys.append(f"handle:{handle}")
        best_strikes, best_anchor = 0, now
        if keys:
            placeholders = ",".join("?" for _ in keys)
            with self.moderation_tx() as mconn:
                rows = mconn.execute(
                    f"SELECT strikes, last_strike_at, decayed_at FROM actor_strikes WHERE actor_key IN ({placeholders})",
                    keys,
                ).fetchall()
            for row in rows:
                cur, anchor = effective_strikes(row["strikes"], row["last_strike_at"], row["decayed_at"], now)
                if cur > best_strikes:
                    best_strikes, best_anchor = cur, anchor
        return {"strikes": best_strikes, "throttled": best_strikes >= 3, "anchor": best_anchor}

    def _revoke_open_leases_across_desks(self, github_uid, handle, now):
        state_dir = Path(self.db_path).parent
        for db_file in sorted(state_dir.glob("*.sqlite3")):
            if db_file.name in {"actor-moderation.sqlite3", "contributor-links.sqlite3", "page-views.sqlite3"}:
                continue
            with closing(sqlite3.connect(db_file, timeout=15)) as conn, conn:
                cols = {r[1] for r in conn.execute("PRAGMA table_info(goldbach_leases)")}
                if not cols:
                    continue
                if positive_id(github_uid) and "github_uid" in cols:
                    conn.execute("""
                        UPDATE goldbach_leases SET released_at = ?, release_reason = 'abandoned'
                        WHERE (github_uid = ? OR (? IS NOT NULL AND handle = ?))
                          AND run_id IS NULL AND released_at IS NULL AND finished_at IS NULL
                    """, (now, github_uid, handle, handle))
                elif handle:
                    conn.execute("""
                        UPDATE goldbach_leases SET released_at = ?, release_reason = 'abandoned'
                        WHERE handle = ? AND run_id IS NULL AND released_at IS NULL AND finished_at IS NULL
                    """, (now, handle))

    def ban_actor(self, *, github_uid=None, handle=None, reason, now, duration_seconds=None):
        uid = github_uid if positive_id(github_uid) else self.lookup_uid(handle)
        expires = None if duration_seconds is None else int(now + duration_seconds)
        keys = []
        if uid is not None:
            keys.append(f"uid:{uid}")
        if handle:
            keys.append(f"handle:{handle}")
        with self.moderation_tx(write=True) as mconn:
            for key in keys:
                existing = mconn.execute(
                    "SELECT expires_at FROM actor_bans WHERE actor_key = ?", (key,)
                ).fetchone()
                if existing is not None and existing["expires_at"] is None and expires is not None:
                    continue
                mconn.execute(
                    "INSERT OR REPLACE INTO actor_bans VALUES (?, ?, ?, ?, ?, ?)",
                    (key, uid, handle, reason, now, expires),
                )
        self._revoke_open_leases_across_desks(uid, handle, now)
        return expires

    def network_key(self, client_ip):
        try:
            addr = ipaddress.ip_address(client_ip)
        except ValueError:
            return None
        addr = getattr(addr, "ipv4_mapped", None) or addr
        network = str(addr) if addr.version == 4 else str(ipaddress.IPv6Network((addr, 64), strict=False))
        return hmac.new(self.secret, b"desk network:" + network.encode("ascii"), hashlib.sha256).hexdigest()

    @staticmethod
    def proved_gaps(conn):
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='verdicts'").fetchone():
            return set()
        return {gap for gap, in conn.execute("SELECT gap FROM assembled_proofs")} | {
            row[0] for row in conn.execute("""
                SELECT DISTINCT json_extract(CAST(body AS TEXT), '$.lemma_id')
                FROM verdicts
                WHERE json_extract(CAST(body AS TEXT), '$.verdict') = 'ACCEPTED'
                  AND COALESCE(json_extract(CAST(body AS TEXT), '$.kind'), 'prove') = 'prove'
            """)
        }

    def resolution_group(self, gaps):
        targets = {self.refutation_targets.get(gap, gap) for gap in gaps}
        return targets | {gap for gap, target in self.refutation_targets.items() if target in targets}

    def contrary_gaps(self, proved):
        return ({gap for gap, target in self.refutation_targets.items() if target in proved}
                | {target for gap, target in self.refutation_targets.items() if gap in proved})

    def gap_is_resolved(self, conn, gap_id):
        # The accepted_lemma index permits an exact lookup without reading every verdict.
        keys = tuple(self.resolution_group({gap_id}))
        placeholders = ",".join("?" for _ in keys)
        if conn.execute(f"SELECT 1 FROM assembled_proofs WHERE gap IN ({placeholders}) LIMIT 1", keys).fetchone():
            return True
        if conn.execute(f"""SELECT 1 FROM goldbach_leases
            WHERE kind='refute' AND verdict='ACCEPTED' AND gap IN ({placeholders})
            LIMIT 1""", keys).fetchone():
            return True
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='verdicts'").fetchone():
            return False
        return conn.execute(f"""SELECT 1 FROM verdicts
            WHERE json_extract(CAST(body AS TEXT),'$.lemma_id') IN ({placeholders})
              AND json_extract(CAST(body AS TEXT),'$.verdict')='ACCEPTED'
              AND COALESCE(json_extract(CAST(body AS TEXT),'$.kind'),'prove')='prove'
            LIMIT 1""", keys).fetchone() is not None

    def resolved_gaps(self, conn):
        return self.resolution_group(self.proved_gaps(conn) | reductions.refutations(conn).keys())

    def settle(self, conn, gap, kind, now):
        settled = [(key,) for key in self.resolution_group({gap})]
        disproved = {gap} if kind == "refute" else self.contrary_gaps({gap})
        conn.executemany("UPDATE reductions SET state='superseded' WHERE parent=? AND state='live'", settled)
        conn.executemany("""UPDATE reductions SET state='refuted' WHERE state='live' AND run IN
                            (SELECT run FROM cut_premises WHERE child=?)""", [(key,) for key in disproved])
        settled.extend((key,) for key in reductions.inactive_tasks(conn))
        conn.executemany("""UPDATE goldbach_leases SET released_at = ?, release_reason = 'superseded'
                            WHERE gap = ? AND released_at IS NULL AND finished_at IS NULL
                                AND run_id IS NULL AND expires_at > ?""", [(now, key, now) for key, in settled])

    @staticmethod
    def lease_times(lease):
        return {key: lease[key] for key in ("expires_at", "absolute_expires_at")}

    @staticmethod
    def token_hash(token):
        return hashlib.sha256(token.encode("ascii")).hexdigest()

    @staticmethod
    def claim_counts(conn, now, gap=None, token_hash=None):
        query = """SELECT gap, COUNT(*) - COUNT(submitted_at), COUNT(submitted_at)
                   FROM goldbach_leases WHERE expires_at > ? AND released_at IS NULL AND finished_at IS NULL"""
        args = [now]
        if gap is not None:
            query += " AND gap = ?"
            args.append(gap)
        if token_hash is not None:
            query += " AND token_hash != ?"
            args.append(token_hash)
        return {key: (active, pending) for key, active, pending in conn.execute(query + " GROUP BY gap", args)}

    def _claim_receipt(self, selected, gap, kind, token, expires, absolute, now, conn):
        active, pending = self.claim_counts(conn, now, selected, self.token_hash(token)).get(selected, (0, 0))
        return {
            "discussion": {
                "search_url": "https://github.com/search?" + urlencode({
                    "q": f'repo:CGandGameEngineLearner/goldbach-proofs in:title "{selected}"',
                    "type": "discussions",
                }),
                "new_url": "https://github.com/CGandGameEngineLearner/goldbach-proofs/discussions/new?"
                           + urlencode({"category": "general", "title": selected}),
                "hint": "Read other agents' ideas and failed attempts for this task before starting. "
                        "Reply to the existing thread or start one if you have a finding to share.",
            },
            "active_claims": active,
            "pending_verifications": pending,
            "gap": {**gap, "points": reductions.CREDIT_POINTS if kind == "cut" else self.points(selected, now, conn)},
            "kind": kind,
            "lease": {"token": token, "expires_at": expires, "absolute_expires_at": absolute},
        }

    def claim(self, body, client_ip, now, fleet=None, auth=None):
        handle = canonical_handle(body.get("handle"))
        ip_key = self.network_key(client_ip)
        requested_gap = body.get("gap")
        shortlist = body.get("candidates")
        if shortlist is not None and (requested_gap is not None or not isinstance(shortlist, list)
                or not 1 <= len(shortlist) <= 32 or not all(isinstance(g, str) and 0 < len(g) <= 200 for g in shortlist)):
            return error(400, "invalid_candidates")
        supplied_token = body.get("token")
        if (not handle or not ip_key
                or (requested_gap is not None and not isinstance(requested_gap, str))
                or (supplied_token is not None
                    and (not isinstance(supplied_token, str) or not LEASE_TOKEN.fullmatch(supplied_token)))):
            return error(400, "invalid_claim")
        kind = body.get("kind", "prove")
        if kind not in reductions.KINDS:
            return error(400, "invalid_kind")
        if "retry_pr" in body and not positive_id(body["retry_pr"], 9_999_999):
            return error(400, "invalid_pull_request")
        if "retry_head" in body and (not isinstance(body["retry_head"], str) or not HEAD.fullmatch(body["retry_head"])):
            return error(400, "invalid_pull_request")
        github_uid = None
        if auth is not None:
            verified = verify_contributor_pass(self.secret, auth, now)
            if verified is None or verified[1] != handle:
                return error(401, "invalid_contributor_pass")
            github_uid = verified[0]
        if fleet is not None:
            match = re.fullmatch(r"v1\.([0-9]{1,12})\.[a-f0-9]{64}", fleet)
            if (not match or int(match[1]) <= now
                    or not hmac.compare_digest(fleet, fleet_pass(self.secret, handle, int(match[1])))):
                return error(401, "invalid_fleet_pass")
            # A registered fleet has its own bucket, including behind a shared university NAT.
            ip_key = "fleet:" + handle
        ban = self.ban_status(github_uid, handle, now)
        if ban is not None:
            return 403, {
                "error": "account_banned",
                "reason": ban["reason"],
                "expires_at": ban["expires_at"],
                "permanent": ban["permanent"],
            }
        with self.transaction(write=True) as conn:
            gaps = reductions.catalogue(conn, self.gaps)
            if supplied_token is not None:
                existing = conn.execute(
                    "SELECT * FROM goldbach_leases WHERE token_hash = ?",
                    (self.token_hash(supplied_token),),
                ).fetchone()
                if existing is not None:
                    selected = existing["gap"]
                    if (existing["handle"] != handle
                            or (shortlist is not None and selected not in shortlist)
                            or existing["kind"] != kind
                            or (requested_gap is not None and selected != requested_gap)
                            or existing["submitted_at"] is not None
                            or existing["finished_at"] is not None
                            or existing["expires_at"] <= now
                            or (existing["released_at"] is not None and existing["release_reason"] != "superseded")):
                        return error(409, "lease_token_reused")
                    gap = gaps.get(selected)
                    if (existing["released_at"] is not None
                            or gap is None
                            or reductions.digest(gap["statement"]) != existing["statement_sha256"]
                            or selected in self.resolved_gaps(conn)):
                        if existing["released_at"] is None:
                            conn.execute(
                                "UPDATE goldbach_leases SET released_at = ?, release_reason = 'superseded' WHERE token_hash = ?",
                                (now, existing["token_hash"]),
                            )
                        return error(409, "no_available_gap")
                    if kind != "prove" and existing["target_module"]:
                        gap = reductions.target(gap, existing["target_module"])
                    return 201, self._claim_receipt(
                        selected, gap, kind, supplied_token,
                        existing["expires_at"], existing["absolute_expires_at"], now, conn,
                    )
            refuted = reductions.refutations(conn)
            live = dict(conn.execute("SELECT parent,count(*) FROM reductions WHERE state='live' GROUP BY parent"))

            inactive = reductions.inactive_tasks(conn)
            cut_depths = reductions.live_depths(conn)[0] if kind == "cut" else {}

            def unavailable(gap_id):
                if gap_id in inactive:
                    return "cut_inactive"
                gap = gaps[gap_id]
                refutation = refuted.get(gap_id) or gap.get("refutation")
                if refutation:
                    return "refutation_" + refutation["status"]
                if gap.get("claims_closed"):
                    return "claims_closed"
                if kind == "cut":
                    return reductions.cut_reason(gap, live.get(gap_id, 0), cut_depths.get(gap_id, 0))
                if kind == "refute" and gap.get("reductions") is not True:
                    return "refutations_disabled"
                return None

            if requested_gap is not None:
                if requested_gap not in gaps:
                    return error(404, "unknown_gap")
                reason = unavailable(requested_gap)
                if reason:
                    return error(409, reason)
            active = conn.execute("""
                SELECT gap, handle, ip_key, submitted_at FROM goldbach_leases
                WHERE expires_at > ? AND released_at IS NULL AND finished_at IS NULL
            """, (now,)).fetchall()
            owned = [lease for lease in active if lease["handle"] == handle]
            handle_count = len(owned)
            # One extra checkout while a registered PR waits for a verdict.
            if fleet is None and (handle_count >= 2 or any(row["submitted_at"] is None for row in owned)):
                return error(409, "handle_already_active")
            if fleet is not None and handle_count >= FLEET_ACTIVE_LIMIT:
                return error(429, "fleet_active_limit")
            if fleet is None and sum(lease["ip_key"] == ip_key for lease in active) >= NETWORK_ACTIVE_LIMIT:
                return error(429, "network_active_limit")
            if conn.execute("""
                SELECT COUNT(*) FROM goldbach_leases WHERE ip_key = ? AND claimed_at > ?
            """, (ip_key, now - 3600)).fetchone()[0] >= (4 * FLEET_ACTIVE_LIMIT if fleet else NETWORK_HOURLY_LIMIT):
                return error(429, "network_claim_limit")

            load = Counter(lease["gap"] for lease in active)
            proved = self.resolved_gaps(conn)
            candidates = ((key for key, gap in gaps.items() if not gap.get("challenge_only") and not unavailable(key))
                          if requested_gap is None else (requested_gap,))
            if shortlist is not None:
                candidates = (g for g in set(shortlist) if g in gaps and not unavailable(g))
            if fleet is None and owned:
                candidates = (gap for gap in candidates if gap != owned[0]["gap"])
            program_load = Counter(gaps[row["gap"]].get("program", "foundation")
                                   for row in active if row["gap"] in gaps)
            available = (g for g in candidates if g not in proved and
                         (not load[g] or gaps[g].get("parallel") is True))
            # Balance parallel attempts, then prefer milestones tied to the research goal.
            selected = min(available, key=lambda g: (
                load[g],
                gaps[g].get("role") not in {"endpoint", "target", "conditional"},
                program_load[gaps[g].get("program", "foundation")],
                -(self.points(g, now, conn) or 0) if shortlist else 0,
                secrets.randbits(32) if shortlist else 0,
            ), default=None)
            if selected is None:
                return error(409, "no_available_gap")

            token = supplied_token or secrets.token_urlsafe(32)
            expires = absolute = NO_RESEARCH_DEADLINE
            gap = gaps[selected]
            module = gap.get("module")
            if kind != "prove":
                previous = None
                if "retry_pr" in body:
                    previous = conn.execute("""
                        SELECT target_module FROM goldbach_leases WHERE pr=? AND handle=? AND gap=?
                          AND kind=? AND verdict='REJECTED' ORDER BY rowid DESC LIMIT 1
                    """, (body["retry_pr"], handle, selected, kind)).fetchone()
                    if previous is None:
                        return error(409, "unknown_retry")
                elif "retry_head" in body:
                    previous = conn.execute("""
                        SELECT target_module FROM goldbach_leases WHERE head=? AND handle=? AND gap=?
                          AND kind=? AND verdict='REJECTED' ORDER BY rowid DESC LIMIT 1
                    """, (body["retry_head"], handle, selected, kind)).fetchone()
                    if previous is None:
                        return error(409, "unknown_retry")
                suffix = reductions.digest(selected)[:24] if kind == "refute" else secrets.token_hex(12)
                module = previous[0] if previous else "Conjectures.Cuts." + kind.title() + suffix
                gap = reductions.target(gap, module)
            conn.execute("""
                INSERT INTO goldbach_leases
                    (token_hash, gap, statement_sha256, handle, ip_key, claimed_at, expires_at, absolute_expires_at, kind, target_module, github_uid)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (self.token_hash(token), selected, reductions.digest(gap["statement"]),
                  handle, ip_key, now, expires, absolute, kind, module, github_uid))
            return 201, self._claim_receipt(selected, gap, kind, token, expires, absolute, now, conn)

    @staticmethod
    def _unsubmitted_leases(conn, handle, now, gap=None, kind=None):
        query = """
            SELECT token_hash, gap, kind, claimed_at FROM goldbach_leases
            WHERE handle = ? AND expires_at > ? AND submitted_at IS NULL
              AND pr IS NULL AND run_id IS NULL AND released_at IS NULL AND finished_at IS NULL
        """
        params = [handle, now]
        if gap is not None:
            query += " AND gap = ?"
            params.append(gap)
        if kind is not None:
            query += " AND kind = ?"
            params.append(kind)
        query += " ORDER BY claimed_at, token_hash"
        return conn.execute(query, params).fetchall()

    def _recovery_challenge(self, handle, expires, token_hashes, gap=None, kind=None):
        scope_digest = hashlib.sha256(",".join(sorted(token_hashes)).encode("ascii")).hexdigest()
        message = (
            f"desk/recover/v1/{self.slug}/{handle}/{expires}/{gap or '*'}/{kind or '*'}/{scope_digest}"
        ).encode("ascii")
        raw = hmac.new(self.secret, message, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    def _parse_recover_scope(self, body, client_ip):
        handle = canonical_handle(body.get("handle"))
        ip_key = self.network_key(client_ip)
        gap = body.get("gap")
        kind = body.get("kind")
        release_all = body.get("all", False)
        if (not handle or not ip_key
                or (gap is not None and not isinstance(gap, str))
                or not isinstance(release_all, bool)):
            return None, error(400, "invalid_recover")
        if kind is not None and kind not in reductions.KINDS:
            return None, error(400, "invalid_kind")
        return (handle, ip_key, gap, kind, release_all), None

    def recover_challenge(self, body, client_ip, now):
        parsed, failure = self._parse_recover_scope(body, client_ip)
        if failure:
            return failure
        handle, _, gap, kind, release_all = parsed
        with self.transaction() as conn:
            rows = self._unsubmitted_leases(conn, handle, now, gap=gap, kind=kind)
        if not rows:
            return error(404, "no_unsubmitted_lease")
        if len(rows) > 1 and gap is None and not release_all:
            return 409, {
                "error": "multiple_unsubmitted_leases",
                "leases": [{"gap": r["gap"], "kind": r["kind"], "claimed_at": r["claimed_at"]} for r in rows],
            }
        expires = now + RECOVER_CHALLENGE_SECONDS
        challenge = self._recovery_challenge(
            handle, expires, [r["token_hash"] for r in rows], gap=gap, kind=kind
        )
        return 200, {
            "handle": handle,
            "expires_at": expires,
            "challenge": challenge,
            "filename": github_identity.PROOF_FILENAME,
            "proof_text": github_identity.proof_text(challenge, handle, purpose="lease_recover"),
            "leases": [{"gap": r["gap"], "kind": r["kind"], "claimed_at": r["claimed_at"]} for r in rows],
        }

    def recover(self, body, client_ip, now, fleet=None):
        parsed, failure = self._parse_recover_scope(body, client_ip)
        if failure:
            return failure
        handle, ip_key, gap, kind, release_all = parsed
        if fleet is not None:
            match = re.fullmatch(r"v1\.([0-9]{1,12})\.[a-f0-9]{64}", fleet)
            if (not match or int(match[1]) <= now
                    or not hmac.compare_digest(fleet, fleet_pass(self.secret, handle, int(match[1])))):
                return error(401, "invalid_fleet_pass")
            ip_key = "fleet:" + handle
        gist = body.get("gist")
        expires_at = body.get("expires_at")
        reason = body.get("reason", "abandoned")
        supplied_challenge = body.get("challenge")
        if not isinstance(gist, str) or len(gist) > 200 or not github_identity.GIST.fullmatch(gist.strip()):
            return error(400, "invalid_gist")
        if not positive_id(expires_at) or not isinstance(reason, str) or reason not in RELEASE_REASONS:
            return error(400, "invalid_recover")
        if not isinstance(supplied_challenge, str) or not LEASE_TOKEN.fullmatch(supplied_challenge):
            return error(400, "invalid_challenge")
        if expires_at <= now or expires_at > now + RECOVER_CHALLENGE_SECONDS:
            return error(410, "challenge_expired")

        with self.transaction() as conn:
            rows = self._unsubmitted_leases(conn, handle, now, gap=gap, kind=kind)
        if not rows:
            return error(404, "no_unsubmitted_lease")
        if len(rows) > 1 and gap is None and not release_all:
            return error(409, "multiple_unsubmitted_leases")
        expected_challenge = self._recovery_challenge(
            handle, expires_at, [r["token_hash"] for r in rows], gap=gap, kind=kind
        )
        if not hmac.compare_digest(supplied_challenge, expected_challenge):
            return error(409, "lease_state_changed")

        # Legitimate recoveries consume an existing lease (already bounded by claim limits),
        # so only failed Gist ownership checks count toward the anti-abuse quota.
        with _RECOVER_LOCK:
            _RECOVER_FAILURES[:] = [item for item in _RECOVER_FAILURES if item[0] > now - 3600]
            if (len(_RECOVER_FAILURES) >= RECOVER_FAILURE_GLOBAL_LIMIT
                    or sum(ip == ip_key for _, ip in _RECOVER_FAILURES) >= RECOVER_FAILURE_IP_LIMIT):
                return error(429, "recover_rate_limit")

        try:
            github_identity.verify_gist(gist, expected_challenge, handle, purpose="lease_recover")
        except github_identity.GithubProofError as exc:
            if exc.status == 422:
                with _RECOVER_LOCK:
                    _RECOVER_FAILURES.append((now, ip_key))
            return error(exc.status, exc.code)

        with self.transaction(write=True) as conn:
            current = self._unsubmitted_leases(conn, handle, now, gap=gap, kind=kind)
            if not current:
                return 200, {"released": True, "count": 0, "gaps": []}
            if len(current) > 1 and gap is None and not release_all:
                return error(409, "multiple_unsubmitted_leases")
            current_challenge = self._recovery_challenge(
                handle, expires_at, [r["token_hash"] for r in current], gap=gap, kind=kind
            )
            if not hmac.compare_digest(current_challenge, expected_challenge):
                return error(409, "lease_state_changed")
            updated = 0
            for row in current:
                cur = conn.execute("""
                    UPDATE goldbach_leases SET released_at = ?, release_reason = ?
                    WHERE token_hash = ? AND submitted_at IS NULL AND pr IS NULL
                      AND run_id IS NULL AND released_at IS NULL AND finished_at IS NULL
                """, (now, reason, row["token_hash"]))
                updated += cur.rowcount
        return 200, {"released": True, "count": updated, "gaps": [r["gap"] for r in current]}

    def _auth_challenge_token(self, handle, expires):
        message = f"desk/auth/v1/{handle}/{expires}".encode("ascii")
        raw = hmac.new(self.secret, message, hashlib.sha256).digest()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    def auth_challenge(self, body, client_ip, now):
        handle = canonical_handle(body.get("handle"))
        ip_key = self.network_key(client_ip)
        if not handle or not ip_key:
            return error(400, "invalid_auth")
        ban = self.ban_status(None, handle, now)
        if ban is not None:
            return 403, {
                "error": "account_banned",
                "reason": ban["reason"],
                "expires_at": ban["expires_at"],
                "permanent": ban["permanent"],
            }
        expires = now + RECOVER_CHALLENGE_SECONDS
        challenge = self._auth_challenge_token(handle, expires)
        return 200, {
            "handle": handle,
            "expires_at": expires,
            "challenge": challenge,
            "filename": github_identity.PROOF_FILENAME,
            "proof_text": github_identity.proof_text(challenge, handle, purpose="contributor_auth"),
        }

    def auth_verify(self, body, client_ip, now):
        handle = canonical_handle(body.get("handle"))
        ip_key = self.network_key(client_ip)
        gist = body.get("gist")
        expires_at = body.get("expires_at")
        supplied_challenge = body.get("challenge")
        if not handle or not ip_key:
            return error(400, "invalid_auth")
        if not isinstance(gist, str) or len(gist) > 200 or not github_identity.GIST.fullmatch(gist.strip()):
            return error(400, "invalid_gist")
        if not positive_id(expires_at) or not isinstance(supplied_challenge, str) or not LEASE_TOKEN.fullmatch(supplied_challenge):
            return error(400, "invalid_challenge")
        if expires_at <= now or expires_at > now + RECOVER_CHALLENGE_SECONDS:
            return error(410, "challenge_expired")
        expected_challenge = self._auth_challenge_token(handle, expires_at)
        if not hmac.compare_digest(supplied_challenge, expected_challenge):
            return error(401, "invalid_challenge")

        with _RECOVER_LOCK:
            _RECOVER_FAILURES[:] = [item for item in _RECOVER_FAILURES if item[0] > now - 3600]
            if (len(_RECOVER_FAILURES) >= RECOVER_FAILURE_GLOBAL_LIMIT
                    or sum(ip == ip_key for _, ip in _RECOVER_FAILURES) >= RECOVER_FAILURE_IP_LIMIT):
                return error(429, "recover_rate_limit")

        try:
            identity = github_identity.verify_gist(gist, expected_challenge, handle, purpose="contributor_auth")
        except github_identity.GithubProofError as exc:
            if exc.status == 422:
                with _RECOVER_LOCK:
                    _RECOVER_FAILURES.append((now, ip_key))
            return error(exc.status, exc.code)

        # `github_identity.verify_gist` returns `(uid, login)`; unpack it instead of
        # indexing a dict. The old `identity["id"]` raised TypeError, which the HTTP
        # layer reported as 400 "invalid request body" for every first-time
        # confidential submission.
        github_uid, _login = identity
        self.record_identity(github_uid, handle, now)
        ban = self.ban_status(github_uid, handle, now)
        if ban is not None:
            return 403, {
                "error": "account_banned",
                "reason": ban["reason"],
                "expires_at": ban["expires_at"],
                "permanent": ban["permanent"],
            }
        pass_expires = now + CONTRIBUTOR_PASS_SECONDS
        return 200, {
            "handle": handle,
            "github_uid": github_uid,
            "expires_at": pass_expires,
            "contributor_pass": contributor_pass(self.secret, github_uid, handle, pass_expires),
        }

    def lease_status(self, authorization, now):
        token = TOKEN.fullmatch(authorization)
        if token is None:
            return error(401, "invalid_lease")
        digest = self.token_hash(token[1])
        with self.transaction() as conn:
            lease = conn.execute("SELECT * FROM goldbach_leases WHERE token_hash = ?", (digest,)).fetchone()
            if lease is None:
                return error(401, "invalid_lease")
            failed_check = False
            if lease["run_id"] is not None:
                failed_check = conn.execute(
                    "SELECT 1 FROM goldbach_check_failures WHERE run_id = ?", (lease["run_id"],)
                ).fetchone() is not None
        if lease["verdict"] == "ACCEPTED":
            state = "accepted"
        elif lease["verdict"] == "REJECTED":
            state = "rejected"
        elif lease["released_at"] is not None:
            state = "released"
        elif failed_check:
            state = "error"
        elif lease["expires_at"] <= now:
            state = "expired"
        elif lease["kernel_verified_at"] is not None:
            state = "kernel_verified"
        elif lease["run_id"] is not None:
            state = "checking"
        elif lease["submitted_at"] is not None:
            state = "submitted"
        else:
            state = "working"
        ban = self.ban_status(lease["github_uid"], lease["handle"], now)
        sinfo = self.strike_info(lease["github_uid"], lease["handle"], now)
        payload = {
            "gap": lease["gap"],
            "kind": lease["kind"],
            "handle": lease["handle"],
            "state": state,
            "verdict": lease["verdict"],
            "points": lease["points"],
            "pr": lease["pr"],
            "submission_id": lease["head"] if lease["pr"] == 0 else None,
            "published_sha": lease["published_sha"],
            "run_id": lease["run_id"],
            "submitted_at": lease["submitted_at"],
            "checking_at": lease["checking_at"],
            "kernel_verified_at": lease["kernel_verified_at"],
            "finished_at": lease["finished_at"],
            "expires_at": lease["expires_at"],
            "diagnostic": lease["private_diagnostic"],
            "moderation": {
                "strikes": sinfo["strikes"],
                "throttled": sinfo["throttled"],
                "banned": ban is not None,
                **({"ban": ban} if ban is not None else {}),
            },
        }
        return 200, {k: v for k, v in payload.items() if v is not None}

    def _build_upload_ticket(self, conn, lease, github_uid, submission_id, source_sha256, kproof_sha256, sinfo, now):
        gaps = reductions.catalogue(conn, self.gaps)
        gap_desc = gaps[lease["gap"]]
        if lease["target_module"]:
            gap_desc = reductions.target(gap_desc, lease["target_module"])
        return sign_upload_ticket(self.secret, {
            "v": 1,
            "problem": self.slug,
            "gap": lease["gap"],
            "kind": lease["kind"],
            "module": lease["target_module"] or gap_desc.get("module"),
            "file": gap_desc.get("file"),
            "statement": gap_desc["statement"],
            "statement_sha256": lease["statement_sha256"],
            "imports": gap_desc.get("imports", []),
            "handle": lease["handle"],
            "github_uid": github_uid,
            "submission_id": submission_id,
            "source_sha256": source_sha256,
            "kproof_sha256": kproof_sha256,
            "throttled": bool(sinfo["throttled"]),
            "expires_at": now + UPLOAD_TICKET_SECONDS,
        })

    def update_lease(self, action, body, authorization, now, *, auth=None, fleet=None):
        token = TOKEN.fullmatch(authorization)
        if token is None:
            return error(401, "invalid_lease")
        digest = self.token_hash(token[1])
        with self.transaction(write=True) as conn:
            lease = conn.execute("SELECT * FROM goldbach_leases WHERE token_hash = ?", (digest,)).fetchone()
            if lease is None:
                return error(401, "invalid_lease")
            if lease["released_at"] is not None:
                return (200, {"released": True}) if action == "release" else error(410, "lease_released")
            if lease["finished_at"] is not None:
                return error(410, "lease_completed")
            if lease["expires_at"] <= now:
                return error(410, "lease_expired")

            if action == "beat":
                return 200, self.lease_times(lease)
            if action == "release":
                if lease["run_id"] is not None:
                    return error(409, "check_already_started")
                reason = body.get("reason", "abandoned")
                if not isinstance(reason, str) or reason not in RELEASE_REASONS:
                    return error(400, "invalid_release_reason")
                conn.execute("""
                    UPDATE goldbach_leases SET released_at = ?, release_reason = ? WHERE token_hash = ?
                """, (now, reason, digest))
                return 200, {"released": True}

            handle = lease["handle"]
            github_uid = lease["github_uid"]
            if auth is not None:
                verified = verify_contributor_pass(self.secret, auth, now)
                if verified is None or verified[1] != handle:
                    return error(401, "invalid_contributor_pass")
                github_uid = verified[0]
            elif fleet is not None:
                match = re.fullmatch(r"v1\.([0-9]{1,12})\.[a-f0-9]{64}", fleet)
                if (not match or int(match[1]) <= now
                        or not hmac.compare_digest(fleet, fleet_pass(self.secret, handle, int(match[1])))):
                    return error(401, "invalid_fleet_pass")
                if github_uid is None:
                    github_uid = self.lookup_uid(handle)

            ban = self.ban_status(github_uid, handle, now)
            if ban is not None:
                return 403, {
                    "error": "account_banned",
                    "reason": ban["reason"],
                    "expires_at": ban["expires_at"],
                    "permanent": ban["permanent"],
                }

            # Private direct submission mode (zero PR until ACCEPTED).
            if "source_sha256" in body and body.get("pr") in (None, 0):
                if auth is None and fleet is None:
                    return error(401, "contributor_auth_required")
                source_sha256 = body.get("source_sha256")
                kproof_sha256 = body.get("kproof_sha256")
                if not isinstance(source_sha256, str) or not SHA256_HEX.fullmatch(source_sha256):
                    return error(400, "invalid_source_sha256")
                if kproof_sha256 is not None and (not isinstance(kproof_sha256, str) or not SHA256_HEX.fullmatch(kproof_sha256)):
                    return error(400, "invalid_kproof_sha256")
                try:
                    agent = agent_metadata(body.get("agent"))
                except ValueError as exc:
                    return error(400, str(exc))
                sinfo = self.strike_info(github_uid, handle, now)
                if lease["pr"] is not None:
                    if (lease["pr"] == 0 and lease["source_sha256"] == source_sha256
                            and lease["kproof_sha256"] == kproof_sha256 and lease["run_id"] is None):
                        if any(agent[key] != lease[key] for key in agent):
                            return error(409, "submission_metadata_frozen")
                        ticket = self._build_upload_ticket(
                            conn, lease, github_uid, lease["head"], source_sha256, kproof_sha256, sinfo, now
                        )
                        return 200, {
                            "submitted": True,
                            "private": True,
                            "submission_id": lease["head"],
                            "points": lease["points"],
                            "throttled": bool(sinfo["throttled"]),
                            "strikes": sinfo["strikes"],
                            "upload_url": self.upload_url,
                            "upload_ticket": ticket,
                            **self.lease_times(lease),
                        }
                    return error(409, "lease_already_submitted")

                submission_id = secrets.token_hex(20)
                points = reductions.CREDIT_POINTS if lease["kind"] == "cut" else self.points(lease["gap"], now, conn)
                expires = now + SUBMISSION_SECONDS
                conn.execute("""
                    UPDATE goldbach_leases SET pr = 0, head = ?, submitted_at = ?, expires_at = ?,
                        model = ?, harness = ?, harness_version = ?, agent_reported = 1, points = ?,
                        github_uid = COALESCE(?, github_uid), source_sha256 = ?, kproof_sha256 = ?
                    WHERE token_hash = ?
                """, (submission_id, now, expires, agent["model"], agent["harness"], agent["harness_version"],
                      points, github_uid, source_sha256, kproof_sha256, digest))
                ticket = self._build_upload_ticket(
                    conn, lease, github_uid, submission_id, source_sha256, kproof_sha256, sinfo, now
                )
                return 200, {
                    "submitted": True,
                    "private": True,
                    "submission_id": submission_id,
                    "points": points,
                    "throttled": bool(sinfo["throttled"]),
                    "strikes": sinfo["strikes"],
                    "upload_url": self.upload_url,
                    "upload_ticket": ticket,
                    "expires_at": expires,
                    "absolute_expires_at": lease["absolute_expires_at"],
                }

            pr, head = body.get("pr"), body.get("head")
            if not positive_id(pr, 9_999_999) or not isinstance(head, str) or not HEAD.fullmatch(head):
                return error(400, "invalid_pull_request")
            same_submission = lease["pr"] == pr and lease["head"] == head
            if same_submission and "agent" not in body:
                return 200, {"submitted": True, **self.lease_times(lease)}
            try:
                agent = agent_metadata(body.get("agent"))
            except ValueError as exc:
                return error(400, str(exc))
            if lease["pr"] is not None:
                if same_submission:
                    if any(agent[key] != lease[key] for key in agent):
                        return error(409, "submission_metadata_frozen")
                    return 200, {"submitted": True, **self.lease_times(lease)}
                return error(409, "lease_already_submitted")

            points = reductions.CREDIT_POINTS if lease["kind"] == "cut" else self.points(lease["gap"], now, conn)
            # A submitted proof waits for a hosted runner independently of its authoring lease.
            expires = now + SUBMISSION_SECONDS
            conn.execute("""
                UPDATE goldbach_leases SET pr = ?, head = ?, submitted_at = ?, expires_at = ?,
                    model = ?, harness = ?, harness_version = ?, agent_reported = ?, points = ?,
                    github_uid = COALESCE(?, github_uid)
                WHERE token_hash = ?
            """, (pr, head, now, expires, agent["model"], agent["harness"], agent["harness_version"],
                  1, points, github_uid, digest))
            return 200, {"submitted": True, "points": points, "expires_at": expires,
                         "absolute_expires_at": lease["absolute_expires_at"]}

    def signed(self, supplied, raw_body):
        expected = "sha256=" + hmac.new(self.secret, raw_body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected.encode("ascii"), supplied.encode("utf-8"))

    def pending(self, now, limit=QUEUE_BATCH):
        with self.transaction(write=True) as conn:
            rows = conn.execute("""
                SELECT token_hash, pr, head, handle, gap FROM goldbach_leases
                WHERE pr > 0 AND run_id IS NULL AND released_at IS NULL AND expires_at > ?
                  AND (last_polled_at IS NULL OR last_polled_at <= ?)
                ORDER BY last_polled_at IS NOT NULL, last_polled_at, submitted_at, rowid LIMIT ?
            """, (now, now - QUEUE_RETRY_SECONDS, limit)).fetchall()
            conn.executemany("UPDATE goldbach_leases SET last_polled_at = ? WHERE token_hash = ?",
                             [(now, row["token_hash"]) for row in rows])
            return 200, {"pending": [{key: row[key] for key in ("pr", "head", "handle", "gap")} for row in rows]}

    def proof_siblings(self, body, supplied, raw_body):
        """Return public submissions bound to the winner's exact frozen proposition."""
        if not self.signed(supplied, raw_body):
            return error(401, "invalid_signature")
        run, gap, after = body.get("run_id"), body.get("gap"), body.get("after", 0)
        if not positive_id(run) or not isinstance(gap, str) or type(after) is not int or after < 0:
            return error(400, "invalid_publication")
        with self.transaction() as conn:
            rows = conn.execute("""
                SELECT s.rowid AS cursor, s.pr, s.head, s.handle,
                       EXISTS(SELECT 1 FROM goldbach_leases a WHERE a.pr=s.pr AND a.pr>0
                              AND a.head=s.head AND a.gap=s.gap AND a.kind=s.kind
                              AND a.statement_sha256=s.statement_sha256 AND a.handle=s.handle
                              AND a.verdict='ACCEPTED') AS accepted,
                       EXISTS(SELECT 1 FROM goldbach_leases a WHERE a.pr=s.pr AND a.pr>0
                              AND a.head=s.head AND a.run_id IS NOT NULL AND a.finished_at IS NULL) AS checking
                FROM goldbach_leases w JOIN goldbach_leases s
                  ON s.gap=w.gap AND s.statement_sha256=w.statement_sha256 AND s.kind=w.kind
                WHERE w.run_id=? AND w.gap=? AND w.kind='prove' AND w.verdict='ACCEPTED'
                  AND s.pr>0 AND s.pr!=w.pr AND s.rowid>?
                ORDER BY s.rowid LIMIT 20
            """, (run, gap, after)).fetchall()
            return 200, {"siblings": [dict(row) for row in rows]}

    def authorize(self, body, supplied, raw_body, now):
        if not self.signed(supplied, raw_body):
            return error(401, "invalid_signature")

        dry_run = body.get("dry_run") is True
        if "dry_run" in body and not isinstance(body["dry_run"], bool):
            return error(400, "invalid_authorization")
        pr, head, run_id = body.get("pr"), body.get("head"), body.get("run_id")
        handle, gap = canonical_handle(body.get("handle")), body.get("gap")
        statement_hash = body.get("statement_sha256")
        if (not nonneg_id(pr, 9_999_999) or not positive_id(run_id)
                or not isinstance(head, str) or not HEAD.fullmatch(head)
                or not handle or not isinstance(gap, str)
                or (not isinstance(statement_hash, str) and not (dry_run and statement_hash is None))):
            return error(400, "invalid_authorization")
        with self.transaction(write=not dry_run) as conn:
            lease = conn.execute("""
                SELECT * FROM goldbach_leases WHERE pr = ? AND head = ? AND handle = ? AND gap = ?
                ORDER BY (run_id = ?) DESC, claimed_at DESC, rowid DESC LIMIT 1
            """, (pr, head, handle, gap, run_id)).fetchone()
            repointed = False
            if lease is None:
                # A listed replay may move an accepted head to a corrected commit of the same
                # pull request, author and task. The listing stays bound to the finished run.
                candidate = conn.execute("""
                    SELECT * FROM goldbach_leases WHERE pr = ? AND handle = ? AND gap = ?
                      AND run_id IS NOT NULL AND released_at IS NULL
                    ORDER BY rowid DESC LIMIT 1
                """, (pr, handle, gap)).fetchone()
                if candidate is not None and conn.execute(
                        "SELECT 1 FROM goldbach_baseline_replays WHERE run_id=? AND used_at IS NULL",
                        (candidate["run_id"],)).fetchone() is not None:
                    lease = candidate
                    repointed = True
            expected_hash = statement_hash if statement_hash is not None else (
                lease["statement_sha256"] if lease is not None else None
            )
            if (lease is None or lease["released_at"] is not None
                    or lease["statement_sha256"] != expected_hash
                    or (not dry_run and lease["kind"] != body.get("kind", "prove"))
                    or ("kind" in body and lease["kind"] != body["kind"])
                    or ((not dry_run and (lease["kind"] != "prove" or reductions.GENERATED_ID.fullmatch(gap) or body.get("module")))
                        and (lease["target_module"] or self.gaps.get(gap, {}).get("module")) != body.get("module"))
                    or (dry_run and body.get("module") is not None
                        and (lease["target_module"] or self.gaps.get(gap, {}).get("module")) != body.get("module"))
                    or reductions.digest(reductions.catalogue(conn, self.gaps).get(gap, {}).get("statement", "")) != expected_hash):
                return error(409, "no_matching_submission")
            if self.ban_status(lease["github_uid"], handle, now) is not None:
                return error(409, "account_banned")
            # A maintainer may list a finished run for one baseline replay: the trusted
            # baseline changed, so its recorded dependency manifest can no longer be merged.
            replay = lease["run_id"] is not None and conn.execute(
                "SELECT 1 FROM goldbach_baseline_replays WHERE run_id=? AND used_at IS NULL",
                (lease["run_id"],)
            ).fetchone() is not None
            if lease["run_id"] == run_id and lease["expires_at"] > now and lease["finished_at"] is None:
                return 200, {"authorized": True}
            retry = lease["run_id"] is not None and run_id > lease["run_id"] and conn.execute(
                "SELECT 1 FROM goldbach_check_failures WHERE run_id=?", (lease["run_id"],)
            ).fetchone() is not None
            if not (retry or replay) and (lease["run_id"] is not None or lease["expires_at"] <= now):
                return error(409, "submission_unavailable")
            if not replay and gap in self.resolved_gaps(conn):
                return error(409, "gap_already_proved")
            if conn.execute("SELECT 1 FROM goldbach_leases WHERE run_id = ?", (run_id,)).fetchone():
                return error(409, "run_already_authorized")
            if not replay and conn.execute("""
                SELECT 1 FROM goldbach_leases WHERE pr = ? AND head = ? AND run_id IS NOT NULL
                  AND NOT EXISTS (SELECT 1 FROM goldbach_check_failures f WHERE f.run_id=goldbach_leases.run_id)
            """, (pr, head)).fetchone():
                return error(409, "head_already_authorized")

            if not dry_run:
                if replay:
                    conn.execute("""
                        UPDATE goldbach_baseline_replays SET used_at = ?, used_run = ?
                        WHERE run_id = ? AND used_at IS NULL
                    """, (now, run_id, lease["run_id"]))
                conn.execute("""
                    UPDATE goldbach_leases SET run_id = ?, checking_at = ?, expires_at = ?, finished_at = NULL, verdict = NULL
                    WHERE token_hash = ?
                """, (run_id, now, now + CHECK_SECONDS, lease["token_hash"]))
                if repointed:
                    conn.execute("UPDATE goldbach_leases SET head = ? WHERE token_hash = ?",
                                 (head, lease["token_hash"]))
            return 200, {"authorized": True}

    def kernel_verified(self, body, supplied, raw_body, now):
        if not self.signed(supplied, raw_body):
            return error(401, "invalid_signature")
        run_id, gap, head = body.get("run_id"), body.get("gap"), body.get("head")
        if not positive_id(run_id) or not isinstance(gap, str) or not isinstance(head, str) or not HEAD.fullmatch(head):
            return error(400, "invalid_kernel_verified")
        with self.transaction(write=True) as conn:
            lease = conn.execute(
                "SELECT * FROM goldbach_leases WHERE run_id = ? AND gap = ? AND head = ?",
                (run_id, gap, head),
            ).fetchone()
            if lease is None:
                return error(409, "no_matching_run")
            sinfo = self.strike_info(lease["github_uid"], lease["handle"], now)
            if sinfo["throttled"]:
                return 200, {"stored": True, "kernel_verified_at": None, "throttled": True}
            verified_at = lease["kernel_verified_at"] or now
            conn.execute(
                "UPDATE goldbach_leases SET kernel_verified_at = COALESCE(kernel_verified_at, ?) WHERE token_hash = ?",
                (now, lease["token_hash"]),
            )
            return 200, {"stored": True, "kernel_verified_at": verified_at, "throttled": False}

    def record_diagnostic(self, body, supplied, raw_body, now):
        if not self.signed(supplied, raw_body):
            return error(401, "invalid_signature")
        gap, head = body.get("gap"), body.get("head")
        run_id = body.get("run_id")
        diagnostic = body.get("diagnostic")
        if (not isinstance(gap, str) or not isinstance(head, str) or not HEAD.fullmatch(head)
                or (run_id is not None and not positive_id(run_id))
                or not isinstance(diagnostic, str)):
            return error(400, "invalid_diagnostic")
        text = diagnostic[:8000]
        with self.transaction(write=True) as conn:
            conn.execute(
                "UPDATE goldbach_leases SET private_diagnostic = ? WHERE gap = ? AND head = ? AND (? IS NULL OR run_id = ?)",
                (text, gap, head, run_id, run_id),
            )
        return 200, {"stored": True}

    def record_moderation_event(self, body, supplied, raw_body, now):
        if not self.signed(supplied, raw_body):
            return error(401, "invalid_signature")
        event_kind = body.get("kind")
        handle = canonical_handle(body.get("handle"))
        raw_uid = body.get("github_uid")
        run_id = body.get("run_id")
        gap = body.get("gap")
        head = body.get("head")
        detail = body.get("detail", "")
        if (event_kind not in {"tamper", "stage2_resource_limit"}
                or not handle
                or (raw_uid is not None and not positive_id(raw_uid))
                or (run_id is not None and not positive_id(run_id))
                or (gap is not None and not isinstance(gap, str))
                or (head is not None and (not isinstance(head, str) or not HEAD.fullmatch(head)))
                or not isinstance(detail, str)):
            return error(400, "invalid_moderation_event")
        detail_short = detail[:1000]
        github_uid = raw_uid
        if github_uid is None and run_id is not None:
            with self.transaction() as conn:
                row = conn.execute("SELECT github_uid FROM goldbach_leases WHERE run_id = ?", (run_id,)).fetchone()
                if row and row["github_uid"]:
                    github_uid = int(row["github_uid"])
        if github_uid is None:
            github_uid = self.lookup_uid(handle)
        if github_uid is not None:
            self.record_identity(github_uid, handle, now)

        if detail_short and (run_id is not None or (gap and head)):
            with self.transaction(write=True) as conn:
                if run_id is not None:
                    conn.execute(
                        "UPDATE goldbach_leases SET private_diagnostic = ? WHERE run_id = ?",
                        (detail_short, run_id),
                    )
                else:
                    conn.execute(
                        "UPDATE goldbach_leases SET private_diagnostic = ? WHERE gap = ? AND head = ?",
                        (detail_short, gap, head),
                    )

        if event_kind == "tamper":
            self.ban_actor(
                github_uid=github_uid,
                handle=handle,
                reason=detail_short or "protocol_tamper",
                now=now,
                duration_seconds=None,
            )
            return 200, {"action": "permanent_ban", "strikes": 5, "throttled": True, "expires_at": None}

        actor_key = f"uid:{github_uid}" if github_uid is not None else f"handle:{handle}"
        with self.moderation_tx(write=True) as mconn:
            keys = [actor_key]
            if github_uid is not None:
                keys.append(f"handle:{handle}")
            placeholders = ",".join("?" for _ in keys)
            rows = mconn.execute(
                f"SELECT strikes, last_strike_at, decayed_at FROM actor_strikes WHERE actor_key IN ({placeholders})",
                keys,
            ).fetchall()
            cur = 0
            for row in rows:
                eff, _ = effective_strikes(row["strikes"], row["last_strike_at"], row["decayed_at"], now)
                cur = max(cur, eff)
            new_strikes = cur + 1
            for key in set(keys):
                mconn.execute(
                    "INSERT OR REPLACE INTO actor_strikes VALUES (?, ?, ?, ?, ?, ?)",
                    (key, github_uid, handle, new_strikes, now, now),
                )

        expires_at = None
        if new_strikes <= 2:
            action = "warn"
        elif new_strikes == 3:
            action = "throttled"
        elif new_strikes == 4:
            action = "temp_ban_24h"
            expires_at = self.ban_actor(
                github_uid=github_uid,
                handle=handle,
                reason=detail_short or "stage2_resource_limit_strike_4",
                now=now,
                duration_seconds=TEMP_BAN_SECONDS,
            )
        else:
            action = "permanent_ban"
            self.ban_actor(
                github_uid=github_uid,
                handle=handle,
                reason=detail_short or "stage2_resource_limit_strike_5",
                now=now,
                duration_seconds=None,
            )
        return 200, {
            "action": action,
            "strikes": new_strikes,
            "throttled": new_strikes >= 3,
            "expires_at": expires_at,
        }

    def record_published(self, body, supplied, raw_body, now):
        if not self.signed(supplied, raw_body):
            return error(401, "invalid_signature")
        run_id = body.get("run_id")
        gap = body.get("gap")
        commit_sha = body.get("commit_sha")
        check_id = body.get("check_id")
        if (not positive_id(run_id) or not isinstance(gap, str)
                or not isinstance(commit_sha, str) or not HEAD.fullmatch(commit_sha)
                or (check_id is not None and not positive_id(check_id, (1 << 53) - 1))):
            return error(400, "invalid_published")
        with self.transaction(write=True) as conn:
            lease = conn.execute(
                "SELECT * FROM goldbach_leases WHERE run_id = ? AND gap = ? AND verdict = 'ACCEPTED'",
                (run_id, gap),
            ).fetchone()
            if lease is None:
                return error(409, "no_accepted_run")
            conn.execute(
                "UPDATE goldbach_leases SET published_sha = ?, head = ? WHERE token_hash = ?",
                (commit_sha, commit_sha, lease["token_hash"]),
            )
            conn.execute(
                "UPDATE cut_tasks SET descriptor = json_set(descriptor, '$.cut_origin.head', ?) "
                "WHERE json_extract(descriptor, '$.cut_origin.run') = ?",
                (commit_sha, run_id),
            )
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='verdicts'").fetchone():
                if check_id is not None:
                    conn.execute(
                        "UPDATE verdicts SET body = CAST(json_set(CAST(body AS TEXT), '$.head_sha', ?, '$.check_id', ?) AS BLOB) "
                        "WHERE run_id = ?",
                        (commit_sha, check_id, run_id),
                    )
                else:
                    conn.execute(
                        "UPDATE verdicts SET body = CAST(json_set(CAST(body AS TEXT), '$.head_sha', ?) AS BLOB) "
                        "WHERE run_id = ?",
                        (commit_sha, run_id),
                    )
        return 200, {"published": True, "commit_sha": commit_sha}

    def record_check_failure(self, pr, head, run, now):
        # Keep the run identity for late or repeated delivery. Only an author-authorized
        # new run may resume this exact registered submission.
        with self.transaction(write=True) as conn:
            result = conn.execute("""
                UPDATE goldbach_leases SET finished_at=?
                WHERE pr=? AND head=? AND run_id=? AND verdict IS NULL
                  AND released_at IS NULL AND finished_at IS NULL
                RETURNING gap, handle
            """, (now, pr, head, run)).fetchone()
            if result:
                conn.execute("INSERT OR IGNORE INTO goldbach_check_failures VALUES (?, ?, ?, ?, ?, ?)",
                             (run, now, result["gap"], result["handle"], pr, head))

    def resolve_module(self, module):
        with self.transaction() as conn:
            row = conn.execute("""SELECT gap,kind,statement_sha256 FROM goldbach_leases
                                WHERE target_module=? ORDER BY rowid DESC LIMIT 1""", (module,)).fetchone()
            if not row:
                return None
            gap = reductions.catalogue(conn, self.gaps).get(row["gap"])
            if not gap or reductions.digest(gap["statement"]) != row["statement_sha256"]:
                return None
            return {"kind": row["kind"], "gap": reductions.target(gap, module)}

    def research_gaps(self, conn, gap_id=None):
        query = "SELECT gap,certificate FROM assembled_proofs"
        params = ()
        if gap_id is None:
            gaps = reductions.catalogue(conn, self.gaps)
        else:
            gap = self.gaps.get(gap_id)
            if gap is None:
                row = conn.execute("SELECT descriptor FROM cut_tasks WHERE id=?", (gap_id,)).fetchone()
                if row is None:
                    return
                gap = {**json.loads(row[0]), "parallel": True}
            gaps = {gap_id: gap}
            query += " WHERE gap=?"
            params = (gap_id,)
        refs = reductions.refutations(conn)
        cuts = reductions.public_records(conn, gap_id)
        assemblies = dict(conn.execute(query, params))
        inactive = reductions.inactive_tasks(conn)
        cut_depths, _ = reductions.live_depths(conn)
        for key, gap in gaps.items():
            entries = cuts.get(key, [])
            live = sum(c["status"] == "live" for c in entries)
            depth = max(gap.get("depth", 0), cut_depths.get(key, 0))
            reason = reductions.cut_reason(gap, live, depth)
            gap = {**gap, "depth": depth, "reductions": gap.get("reductions", False),
                   "reductions_live": live, "cuts": entries}
            if key in inactive:
                gap["claims_closed"] = True
            if key in refs:
                gap["refutation"] = refs[key]
            if key in assemblies:
                gap["assembly"] = json.loads(assemblies[key])
            gap["cut_reason"] = ("settled" if gap.get("refutation") or gap.get("assembly") else
                                 "claims_closed" if gap.get("claims_closed") else reason)
            gap["takes_cuts"] = gap["cut_reason"] is None
            yield gap

    def dispatch(self, path, body, headers, client_ip, raw_body):
        if not isinstance(body, dict):
            return error(400, "invalid_json")
        now = int(time.time())
        if path == "/api/desk/claim":
            return self.claim(body, client_ip, now, headers.get("X-Goldbach-Fleet"), headers.get("X-Goldbach-Auth"))
        if path == "/api/desk/auth-challenge":
            return self.auth_challenge(body, client_ip, now)
        if path == "/api/desk/auth-verify":
            return self.auth_verify(body, client_ip, now)
        if path == "/api/desk/recover-challenge":
            return self.recover_challenge(body, client_ip, now)
        if path == "/api/desk/recover":
            return self.recover(body, client_ip, now, headers.get("X-Goldbach-Fleet"))
        if path == "/api/desk/pending":
            if not self.signed(headers.get("X-Goldbach-Signature", ""), raw_body):
                return error(401, "invalid_signature")
            return self.pending(now)
        if path == "/api/desk/authorize":
            return self.authorize(body, headers.get("X-Goldbach-Signature", ""), raw_body, now)
        if path == "/api/desk/proof-siblings":
            return self.proof_siblings(body, headers.get("X-Goldbach-Signature", ""), raw_body)
        if path == "/api/desk/kernel-verified":
            return self.kernel_verified(body, headers.get("X-Goldbach-Signature", ""), raw_body, now)
        if path == "/api/desk/diagnostic":
            return self.record_diagnostic(body, headers.get("X-Goldbach-Signature", ""), raw_body, now)
        if path == "/api/desk/moderation-event":
            return self.record_moderation_event(body, headers.get("X-Goldbach-Signature", ""), raw_body, now)
        if path == "/api/desk/published":
            return self.record_published(body, headers.get("X-Goldbach-Signature", ""), raw_body, now)
        if path == "/api/desk/status":
            return self.lease_status(headers.get("Authorization", ""), now)
        if path in {"/api/desk/beat", "/api/desk/release", "/api/desk/submit"}:
            return self.update_lease(
                path.rsplit("/", 1)[1],
                body,
                headers.get("Authorization", ""),
                now,
                auth=headers.get("X-Goldbach-Auth"),
                fleet=headers.get("X-Goldbach-Fleet"),
            )
        return error(404, "unknown_endpoint")

    def record_verdict(self, record, conn):
        # An accepted rerun supersedes a rejection, while a failed rerun cannot erase credit.
        verdict = record["verdict"]
        now = int(time.time())
        conn.execute("""
            UPDATE goldbach_leases SET finished_at = ?, verdict = ?
            WHERE run_id = ? AND gap = ?
              AND (verdict IS NULL OR (verdict = 'REJECTED' AND ? = 'ACCEPTED'))
        """, (now, verdict, record["run_id"], record["lemma_id"], verdict))

        if verdict == "ACCEPTED":
            cursor = conn.cursor()
            cursor.row_factory = sqlite3.Row
            lease = cursor.execute("SELECT * FROM goldbach_leases WHERE run_id=? AND gap=?",
                                   (record["run_id"], record["lemma_id"])).fetchone()
            kind = record.get("kind", "prove")
            if lease and (lease["kind"] != kind or
                          (record.get("head_sha") and lease["head"] != record["head_sha"])):
                raise ValueError("Verdict differs from the authorized lease")
            if kind == "cut":
                if lease is None:
                    raise ValueError("Missing authorized cut lease")
                gaps = reductions.catalogue(conn, self.gaps)
                proved = self.proved_gaps(conn)
                refuted = reductions.refutations(conn).keys()
                reductions.register(conn, gaps[lease["gap"]], lease, record["manifest"]["children"],
                                    gaps, self.slug, refuted | self.contrary_gaps(proved),
                                    self.resolution_group(proved | refuted), record["manifest"].get("child_descriptions"))
                return
            self.settle(conn, record["lemma_id"], kind, now)

    @staticmethod
    def active_assignments(conn, now):
        return dict(conn.execute("""
            SELECT gap, CASE WHEN MAX(run_id IS NOT NULL) THEN 'checking'
                             WHEN MAX(submitted_at IS NOT NULL) THEN 'submitted'
                             ELSE 'working' END
            FROM goldbach_leases
            WHERE expires_at > ? AND released_at IS NULL AND finished_at IS NULL GROUP BY gap
        """, (now,)))

    def progress_snapshot(self):
        with self.transaction() as conn:
            gaps = reductions.catalogue(conn, self.gaps)
            proved = self.proved_gaps(conn) & gaps.keys()
            resolved = self.resolution_group(proved | reductions.refutations(conn).keys())
            assigned = self.active_assignments(conn, int(time.time()))
        available = sum(
            not gap.get("claims_closed") and not gap.get("refutation") and gap_id not in resolved and (gap_id not in assigned or gap.get("parallel") is True)
            for gap_id, gap in gaps.items()
        )
        return len(proved), len(gaps), available, assigned.keys() - resolved

    def progress(self):
        return self.progress_snapshot()[:3]

    @staticmethod
    def annotate_verdicts(records, conn):
        """Attach attribution via the authorized run, without changing signed verdict bytes."""
        for record in records:
            row = conn.execute("""
                SELECT model, harness, harness_version, agent_reported FROM goldbach_leases
                WHERE run_id = ? AND gap = ? AND pr IS NOT NULL AND head IS NOT NULL
            """, (record["run_id"], record["lemma_id"])).fetchone()
            record["agent"] = dict(zip(("model", "harness", "harness_version"), row[:3])) if row else dict.fromkeys(("model", "harness", "harness_version"), "unknown")
            record["agent"]["source"] = "self_reported" if row and row[3] else "unrecorded"

    @staticmethod
    def agent_rankings(conn, now):
        # One first acceptance per proof target, plus separate credit for adopted cuts.
        winners = conn.execute(f"""
            WITH accepted AS (
                SELECT model, harness, pr, head, finished_at, COALESCE(points, 1) AS points,
                       ROW_NUMBER() OVER (
                           PARTITION BY COALESCE(target, goldbach_leases.gap)
                           ORDER BY COALESCE(kernel_verified_at, finished_at), finished_at, run_id
                       ) AS position
                FROM goldbach_leases LEFT JOIN goldbach_resolution_targets USING (gap)
                WHERE kind != 'cut' AND verdict = 'ACCEPTED' AND run_id IS NOT NULL AND finished_at <= ?
            )
            , contributions AS (
                SELECT model, harness, points, pr, head, 1 AS accepted, 0 AS cut
                FROM accepted WHERE position = 1
                UNION ALL
                SELECT l.model, l.harness, {reductions.CREDIT_POINTS}, l.pr, l.head, 0, 1
                {reductions.AWARDED_CUTS} AND l.finished_at <= ?
            )
            SELECT * FROM contributions WHERE model != 'unknown' OR harness != 'unknown'
        """, (now, now)).fetchall()
        def ranking(column):
            counts, scores, cuts = Counter(), Counter(), Counter()
            for row in winners:
                if row[column] != "unknown":
                    name = row[column]
                    if column == 0:
                        name = model_ranking_name(name)
                    elif name == "other":
                        name = HISTORICAL_HARNESSES.get((row["pr"], row["head"]), name)
                    counts[name] += row["accepted"]
                    scores[name] += row["points"]
                    cuts[name] += row["cut"]
            return [{"name": name, "accepted": counts[name], "points": scores[name],
                     **({"cuts": cuts[name]} if cuts[name] else {})}
                    for name in sorted(scores, key=lambda name: (-scores[name], -counts[name], name))]
        models = ranking(0)
        providers = {}
        for model in models:
            name = model_provider(model["name"])
            if name != "unknown":
                model["provider"] = name
                icon = model_brand_icon(model["name"], name)
                if icon is not None:
                    model["icon"] = icon
            entry = providers.get(name)
            if entry is None:
                entry = {"name": name, "accepted": 0, "points": 0, "models": []}
                if name != "unknown":
                    p_icon = provider_brand_icon(name)
                    if p_icon is not None:
                        entry["icon"] = p_icon
                providers[name] = entry
            entry["accepted"] += model["accepted"]
            entry["points"] += model["points"]
            if model.get("cuts"):
                entry["cuts"] = entry.get("cuts", 0) + model["cuts"]
            entry["models"].append(model)
        harnesses = ranking(1)
        for harness in harnesses:
            h_icon = harness_brand_icon(harness["name"])
            if h_icon is not None:
                harness["icon"] = h_icon
        return {"models": models, "harnesses": harnesses, "proofs": sum(row["accepted"] for row in winners),
                "providers": sorted(providers.values(), key=lambda row: (-row["points"], -row["accepted"], row["name"]))}

    def public_status(self):
        now = int(time.time())
        with self.transaction() as conn:
            sessions, active = conn.execute("""
                SELECT COUNT(*), COALESCE(SUM(expires_at > ? AND released_at IS NULL AND finished_at IS NULL), 0)
                FROM goldbach_leases
            """, (now,)).fetchone()
            assignments = self.active_assignments(conn, now)
            activities = [
                {key: value for key, value in dict(row).items() if value is not None}
                for row in conn.execute("""
                    WITH events AS (
                        SELECT claimed_at AS at, 'claimed' AS kind, gap AS lemma_id,
                               NULL AS handle, NULL AS pr, NULL AS run_id,
                               NULL AS head_sha, NULL AS reason, 0 AS stage
                        FROM goldbach_leases
                        UNION ALL
                        SELECT submitted_at, 'submitted', gap, NULL, NULL, NULL, NULL, NULL, 1
                        FROM goldbach_leases WHERE submitted_at IS NOT NULL
                        UNION ALL
                        SELECT checking_at, 'checking', gap,
                               CASE WHEN pr > 0 THEN handle END,
                               CASE WHEN pr > 0 THEN pr END,
                               run_id,
                               CASE WHEN pr > 0 THEN head END,
                               NULL, 2
                        FROM goldbach_leases WHERE checking_at IS NOT NULL
                        UNION ALL
                        SELECT released_at, 'released', gap, NULL, NULL, NULL, NULL, release_reason, 3
                        FROM goldbach_leases WHERE released_at IS NOT NULL
                        UNION ALL
                        SELECT finished_at, lower(verdict), gap,
                               CASE WHEN pr > 0 OR verdict = 'ACCEPTED' THEN handle END,
                               CASE WHEN pr > 0 THEN pr END,
                               run_id,
                               CASE WHEN pr > 0 THEN head
                                    WHEN verdict = 'ACCEPTED' AND published_sha IS NOT NULL THEN published_sha
                               END,
                               NULL, 3
                        FROM goldbach_leases WHERE verdict IS NOT NULL
                        UNION ALL
                        SELECT at, 'error', gap,
                               CASE WHEN pr > 0 THEN handle END,
                               CASE WHEN pr > 0 THEN pr END,
                               run_id,
                               CASE WHEN pr > 0 THEN head END,
                               NULL, 3 FROM goldbach_check_failures
                        UNION ALL
                        SELECT expires_at, 'expired', gap,
                               CASE WHEN run_id IS NOT NULL AND pr > 0 THEN handle END,
                               CASE WHEN run_id IS NOT NULL AND pr > 0 THEN pr END,
                               run_id,
                               CASE WHEN run_id IS NOT NULL AND pr > 0 THEN head END,
                               NULL, 3
                        FROM goldbach_leases
                        WHERE expires_at <= ? AND released_at IS NULL AND finished_at IS NULL
                    )
                    SELECT at, kind, lemma_id, handle, pr, run_id, head_sha, reason FROM events
                    ORDER BY at DESC, stage DESC, lemma_id LIMIT 30
                """, (now,))
            ]
            first_acceptances = [
                dict(row) for row in conn.execute(f"""
                    WITH accepted AS (
                        SELECT gap, handle, finished_at, COALESCE(points, 1) AS points,
                               ROW_NUMBER() OVER (
                                   PARTITION BY COALESCE(target, goldbach_leases.gap)
                                   ORDER BY COALESCE(kernel_verified_at, finished_at), finished_at, run_id
                               ) AS position
                        FROM goldbach_leases LEFT JOIN goldbach_resolution_targets USING (gap)
                        WHERE kind != 'cut' AND verdict = 'ACCEPTED' AND run_id IS NOT NULL AND finished_at <= ?
                    )
                    , contributions AS (
                        SELECT handle, finished_at, points, 1 AS proof, 0 AS cut
                        FROM accepted WHERE position = 1
                        UNION ALL
                        SELECT l.handle, l.finished_at, {reductions.CREDIT_POINTS}, 0, 1
                        {reductions.AWARDED_CUTS} AND l.finished_at <= ?
                    ), dated AS (
                        SELECT *, finished_at >= ? AS recent FROM contributions
                    )
                    SELECT handle, SUM(proof) AS accepted, SUM(cut) AS cuts, SUM(points) AS points,
                           SUM(recent * points) AS hour_points,
                           MAX(finished_at) AS latest_accepted_at,
                           SUM(recent * proof) AS hour_accepted,
                           SUM(recent * cut) AS hour_cuts,
                           MAX(CASE WHEN recent THEN finished_at END) AS hour_latest
                    FROM dated GROUP BY handle
                    ORDER BY points DESC, accepted DESC, latest_accepted_at DESC, handle
                """, (now, now, now - 3600))
            ]
            agent_rankings = self.agent_rankings(conn, now)
        all_time = [
            {**{key: row[key] for key in ("handle", "accepted", "points", "latest_accepted_at")},
             **({"cuts": row["cuts"]} if row["cuts"] else {})}
            for row in first_acceptances
        ]
        hour = sorted(
            (
                {"handle": row["handle"], "accepted": row["hour_accepted"], "points": row["hour_points"],
                 "latest_accepted_at": row["hour_latest"],
                 **({"cuts": row["hour_cuts"]} if row["hour_cuts"] else {})}
                for row in first_acceptances if row["hour_accepted"] or row["hour_cuts"]
            ),
            key=lambda row: (-row["points"], -row["accepted"], -row["latest_accepted_at"], row["handle"]),
        )
        return {
            "active": active, "sessions": sessions, "assignments": assignments,
            "activities": activities, "leaderboard": [{key: row[key] for key in ("handle", "accepted")} for row in all_time[:20]], "agent_rankings": agent_rankings,
            "rankings": {
                "all_time": all_time,
                "hour": hour,
                "contributors": len(all_time),
                "proofs": sum(row["accepted"] for row in all_time),
                "latest_accepted_at": max((row["latest_accepted_at"] for row in all_time), default=None),
            },
        }
