"""DACF 本地最小演示。

运行方式（需要已安装 Charm-Crypto 的 charm 环境）：

    python -m development.demo

演示内容：
    1. 创建全局参数和属性机构
    2. 为用户签发 ROLE/DEGREE 两个属性
    3. 用属性策略加密一段文本
    4. 将 SM4 密文保存到临时 SQLite 数据库
    5. 使用用户私钥解密并验证原文

临时数据库会在程序结束后自动删除，不会修改开发目录中的历史数据库。
"""

from contextlib import redirect_stdout
from io import StringIO
from tempfile import TemporaryDirectory
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from charm.toolbox.pairinggroup import PairingGroup

from DACF import DACF, HybridDecrypt, HybridEncrypt


def main():
    group = PairingGroup("MNT224")
    scheme = DACF(group)

    # 1. 全局参数和属性机构（UT）
    gp = scheme.GlobalSetup()
    authority_pk, authority_msk = scheme.AuthSetup(gp, "UT")
    public_keys = {"UT": authority_pk}
    master_keys = {"UT": authority_msk}

    # 2. 给 USER_001 签发满足下面策略所需的两个完整属性
    gid = "USER_001"
    attributes = {"ROLE:STUDENT@UT", "DEGREE:PHD@UT"}
    user_key = scheme.KeyGen(
        gp,
        gid,
        master_keys,
        attributes,
        time=1700000000,
    )

    policy = "(ROLE:STUDENT@UT and DEGREE:PHD@UT)"
    plaintext = "DACF 混合加密演示"

    # 数据库和解密输出目录均放在临时目录中。
    with TemporaryDirectory(prefix="dacf-demo-") as temp_dir:
        temp_dir = Path(temp_dir)
        database = temp_dir / "demo.sqlite3"
        output_dir = temp_dir / "decrypted_files"

        # HybridEncrypt 当前保留了调试输出；这里只隐藏内部密文详情，
        # 让演示输出聚焦在调用结果上。
        with redirect_stdout(StringIO()):
            hybrid_ct = HybridEncrypt(
                group,
                scheme,
                gp,
                public_keys,
                gid,
                plaintext,
                policy,
                db_path=database,
            )

        restored = HybridDecrypt(
            group,
            scheme,
            gp,
            user_key,
            hybrid_ct,
            db_path=database,
            output_dir=output_dir,
        )

        assert restored == plaintext
        assert scheme.verifyAggregatedPartialAttributeKeyHash(user_key)

        print("=== DACF demo ===")
        print("用户:", gid)
        print("属性:", ", ".join(sorted(user_key["attr_names"])))
        print("策略:", policy)
        print("密文地址:", hybrid_ct["data_ct_addr"])
        print("密文哈希:", hybrid_ct["data_ct_hash"])
        print("解密结果:", restored)
        print("验证: 加密和解密成功，原文一致。")


if __name__ == "__main__":
    main()
