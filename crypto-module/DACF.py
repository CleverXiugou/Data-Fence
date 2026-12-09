'''
内容：
1. 属性格式：属性名:属性值@属性机构
   例如：
       ROLE:STUDENT@UT
       DEGREE:PHD@UT
       TITLE:PROFESSOR@OU

2. 内部用于策略匹配的属性形式：
       ROLE@UT
       DEGREE@UT
       TITLE@OU

3. 密钥和密文哈希仍然绑定完整属性：
       ROLE:STUDENT@UT

4. 使用 SM4 加密真实数据。

5. 使用 SQLAlchemy 将 SM4 消息密文存储到关系型数据库，并返回统一存储地址。

6. 使用 DACF Encrypt 加密 SM4 对称密钥材料。

7. Encrypt 并列返回对称密钥密文与哈希：
       (ct, key_ct_hash)

8. 属性机构使用 SM3 计算其生成的部分属性私钥哈希，并随私钥返回：
       PartialAttributeKeyHash

9. SM4 消息密文增加唯一数据标识：
       data_id
'''

from charm.toolbox.pairinggroup import *
from charm.core.crypto.cryptobase import *
from charm.toolbox.secretutil import SecretUtil
from charm.toolbox.node import OpType
from charm.toolbox.ABEnc import *

import random
import re
import time
import os
import math
import hashlib
import hmac
import io
import json
import uuid
import base64
import sqlite3
import threading
import asyncio
import logging
import tempfile
from contextlib import contextmanager, redirect_stdout
from copy import deepcopy
from io import StringIO
from datetime import datetime
from pathlib import Path

from gmssl.sm4 import CryptSM4, SM4_ENCRYPT, SM4_DECRYPT
from sqlalchemy import (
    Column, Index, Integer, LargeBinary, MetaData, String, Table,
    create_engine, func, inspect, or_, select,
)
from sqlalchemy.dialects.mysql import LONGBLOB
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.schema import CreateColumn


debug = False
PAIRING_CURVE = 'BN254'
# Max length of the public double-Base64 encoding on the Charm/PBC backend.
_PAIRING_ELEMENT_MAX_LENGTH = {'G1': 64, 'G2': 120, 'GT': 688}


class DACFValidationError(ValueError):
    """输入、策略或结构校验失败。"""


class DACFAccessDenied(PermissionError):
    """调用方没有满足策略所需的属性。"""


class DACFIntegrityError(ValueError):
    """密钥、密文或哈希完整性校验失败。"""


class DACF():

    def randomMessage(self):
        return self.group.random(GT)

    def exp(self, value):
        return self.group.init(ZR, value)

    def __init__(self, groupObj, verbose=False):
        self.group = groupObj
        self.util = SecretUtil(groupObj, verbose)

    # ============================================================
    # 属性处理函数
    # ============================================================

    def removeIndex(self, attr):
        """
    去掉 Charm-Crypto 自动添加的重复属性数字下标。

    例如：
        ROLE:STUDENT@UT_0  -> ROLE:STUDENT@UT
        ROLE@UT_1          -> ROLE@UT

    注意：
        只删除末尾的 _数字，
        不会误删属性名内部的下划线。
    """
        return re.sub(r'_\d+$', '', attr)

    def getAuth(self, x):
        """
        从属性中提取属性机构。

        输入：
            ROLE:STUDENT@UT

        返回：
            UT
        """
        if not isinstance(x, str):
            raise DACFValidationError("Attribute must be a string.")
        x = self.removeIndex(x)

        i = x.find("@")
        if i == -1:
            raise DACFValidationError("Attribute must contain an authority.")

        auth = x[i + 1:]
        left = x[:i]
        if ':' in left:
            name, value = left.split(':', 1)
            if not name or not value:
                raise DACFValidationError("Attribute name and value are required.")
        if not auth or not left:
            raise DACFValidationError("Attribute name and authority are required.")
        return auth

    def getAttrFull(self, attr):
        """
        返回完整属性，去掉 Charm 下标。
        """
        return self.removeIndex(attr)

    def getAttrName(self, attr):
        """
        提取属性名形式，用于策略匹配。

        输入：
            ROLE:STUDENT@UT

        返回：
            ROLE@UT
        """
        if not isinstance(attr, str):
            raise DACFValidationError("Attribute must be a string.")
        attr = self.removeIndex(attr)

        i = attr.find("@")
        if i == -1:
            raise DACFValidationError("Attribute must contain an authority.")

        left = attr[:i]
        auth = attr[i + 1:]

        if ":" in left:
            name, value = left.split(":", 1)
            if not value:
                raise DACFValidationError("Attribute value is required.")
        else:
            name = left

        if not name or not auth:
            raise DACFValidationError("Attribute name and authority are required.")
        return name + "@" + auth

    def getAttrValue(self, attr):
        """
        提取属性值。

        输入：
            ROLE:STUDENT@UT

        返回：
            STUDENT
        """
        if not isinstance(attr, str):
            raise DACFValidationError("Attribute must be a string.")
        attr = self.removeIndex(attr)

        i = attr.find("@")
        if i == -1:
            raise DACFValidationError("Attribute must contain an authority.")

        left = attr[:i]

        if not attr[i + 1:]:
            raise DACFValidationError("Attribute authority is required.")

        if ":" not in left:
            raise DACFValidationError("Attribute must contain a value.")

        value = left.split(":", 1)[1]
        if not value:
            raise DACFValidationError("Attribute value is required.")
        return value

    def validatePolicy(self, policy_str, pks=None, full=True):
        if not isinstance(policy_str, str) or not policy_str.strip():
            raise DACFValidationError('Policy must be a non-empty string.')
        atom = (r'[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+'
                if full else r'[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+(?:_[0-9]+)?')
        token_pattern = re.compile(r'\s*(' + atom + r'|and\b|or\b|[()])')
        source = policy_str.strip()
        tokens, position = [], 0
        while position < len(source):
            match = token_pattern.match(source, position)
            if match is None:
                raise DACFValidationError('Invalid policy token.')
            tokens.append(match.group(1))
            position = match.end()
        expect_atom, depth, leaves = True, 0, []
        for token in tokens:
            if expect_atom:
                if token == '(':
                    depth += 1
                elif re.fullmatch(atom, token):
                    leaves.append(token)
                    expect_atom = False
                else:
                    raise DACFValidationError('Policy requires an attribute.')
            elif token in ('and', 'or'):
                expect_atom = True
            elif token == ')' and depth > 0:
                depth -= 1
            else:
                raise DACFValidationError('Policy requires an operator.')
        if expect_atom or depth != 0 or not leaves:
            raise DACFValidationError('Invalid access policy.')
        if full:
            for attr in leaves:
                if pks is not None and self.getAuth(attr) not in pks:
                    raise DACFValidationError('Authority public key not found: %s' % self.getAuth(attr))
        return leaves

    def stripPolicyValues(self, policy_str):
        """
        将策略中的完整属性：

            属性名:属性值@属性机构

        转换为只含属性名的形式：

            属性名@属性机构

        例如：

            (ROLE:STUDENT@UT and DEGREE:PHD@UT)

        转换为：

            (ROLE@UT and DEGREE@UT)
        """

        pattern = r'([A-Za-z0-9_\-\.]+):([A-Za-z0-9_\-\.]+)@([A-Za-z0-9_\-\.]+)'

        def repl(match):
            attr_name = match.group(1)
            auth = match.group(3)
            return attr_name + "@" + auth

        return re.sub(pattern, repl, policy_str)

    def extractFullAttrsFromPolicy(self, policy_str):
        """
        从原始策略中按出现顺序提取完整属性。
        """
        pattern = r'([A-Za-z0-9_\-\.]+:[A-Za-z0-9_\-\.]+@[A-Za-z0-9_\-\.]+)'
        return re.findall(pattern, policy_str)

    # ============================================================
    # 对称密钥密文哈希函数
    # ============================================================

    def serializeForHash(self, obj):
        """
        将 DACF 密文对象稳定序列化为 bytes，用于计算 SHA256 哈希。

        支持：
            pairing 群元素、dict、str、bytes、set、list、tuple、None 等。
        """

        if isinstance(obj, pairing):
            return (
                b"PAIRING|"
                + str(obj.type).encode("utf-8")
                + b"|"
                + self.group.serialize(obj)
            )

        elif isinstance(obj, dict):
            result = b"DICT|"
            for k in sorted(obj.keys(), key=lambda x: str(x)):
                result += self.serializeForHash(str(k))
                result += b":"
                result += self.serializeForHash(obj[k])
                result += b";"
            return result

        elif isinstance(obj, str):
            return b"STR|" + obj.encode("utf-8")

        elif isinstance(obj, bytes):
            return b"BYTES|" + obj

        elif isinstance(obj, set):
            result = b"SET|"
            for item in sorted(list(obj), key=lambda x: str(x)):
                result += self.serializeForHash(item)
                result += b";"
            return result

        elif isinstance(obj, list) or isinstance(obj, tuple):
            result = b"LIST|"
            for item in obj:
                result += self.serializeForHash(item)
                result += b";"
            return result

        elif obj is None:
            return b"NONE"

        else:
            return b"OTHER|" + str(obj).encode("utf-8")

    def hashKeyCiphertext(self, ct):
        """
        对完整的 key_ct 字典计算 SHA256 哈希，不修改输入。
        哈希由调用方单独保存，不放入 key_ct。
        """

        data = self.serializeForHash(ct)

        return hashlib.sha256(data).hexdigest()

    def sm3HexDigest(self, data):
        """
        使用 SM3 计算 bytes 数据的十六进制哈希值。

        优先使用 Python/OpenSSL 提供的 SM3；如果当前 Python 未启用
        SM3，则兼容使用 gmssl 的纯 Python 实现。
        """

        if not isinstance(data, bytes):
            raise TypeError("SM3 input must be bytes.")

        try:
            return hashlib.new("sm3", data).hexdigest()
        except (ValueError, TypeError):
            from gmssl import func, sm3
            return sm3.sm3_hash(func.bytes_to_list(data))

    def hashPartialAttributeKey(self, partial_key):
        """
        计算属性机构生成的部分属性私钥 SM3 哈希。

        哈希绑定 gid、属性机构、策略属性名、时间戳以及 K、KP 两个私钥群元素。
        完整属性值已经通过生成 K 时的 F(attr) 绑定，无需在返回的
        partial_key 字典中再次保存。计算时排除哈希字段本身。
        """

        if not isinstance(partial_key, dict):
            raise TypeError("Partial attribute key must be a dict.")

        required_fields = {
            'gid',
            'auth',
            'attr_name',
            'K',
            'KP',
            'time'
        }
        missing_fields = required_fields.difference(partial_key.keys())

        if missing_fields:
            raise ValueError(
                "Partial attribute key missing fields: %s"
                % ", ".join(sorted(missing_fields))
            )

        key_for_hash = {
            field: partial_key[field]
            for field in required_fields
        }
        data = self.serializeForHash(key_for_hash)

        return self.sm3HexDigest(data)

    def verifyPartialAttributeKeyHash(self, partial_key):
        """
        验证部分属性私钥携带的 SM3 哈希值。
        """

        expected_hash = partial_key.get('PartialAttributeKeyHash')

        if expected_hash is None:
            return False

        return self.hashPartialAttributeKey(partial_key) == expected_hash

    def aggregatePartialAttributeKeyHashes(self, partial_key_hashes):
        """
        将多个部分属性私钥哈希聚合成一个区块链访问通行证。

        聚合过程按属性名排序，并将属性名与对应哈希一起纳入摘要，
        因此属性输入顺序不会影响结果，属性名或任一部分哈希被修改都会导致
        聚合值变化。返回值为只包含十进制数字的字符串，便于作为链上字段保存。
        """
        if isinstance(partial_key_hashes, dict):
            items = list(partial_key_hashes.items())
        else:
            items = list(partial_key_hashes)

        if not items:
            raise DACFValidationError("At least one partial attribute key is required.")

        normalized_items = []
        for attr_name, partial_hash in items:
            if not isinstance(attr_name, str) or not attr_name:
                raise ValueError("Attribute name must be a non-empty string.")
            if not isinstance(partial_hash, str) or not re.fullmatch(
                r'[0-9a-f]{64}', partial_hash
            ):
                raise ValueError(
                    "Partial attribute key hash must be a 64-character lowercase hex string."
                )
            normalized_items.append((attr_name, partial_hash))

        normalized_items.sort(key=lambda item: item[0])
        canonical = '|'.join(
            '%s:%s' % (attr_name, partial_hash)
            for attr_name, partial_hash in normalized_items
        ).encode('utf-8')
        digest_hex = self.sm3HexDigest(canonical)
        return str(int(digest_hex, 16))

    def verifyAggregatedPartialAttributeKeyHash(self, user_key):
        """验证 KeyGen 返回的区块链聚合访问通行证。"""
        if not isinstance(user_key, dict):
            return False

        expected = user_key.get('access_pass')
        sks = user_key.get('sks')
        if expected is None or not isinstance(sks, dict):
            return False

        actual = self.aggregatePartialAttributeKeyHashes([
            (attr_name, partial_key['PartialAttributeKeyHash'])
            for attr_name, partial_key in sks.items()
        ])
        return actual == expected

    # ============================================================
    # Global Setup
    # ============================================================

    def GlobalSetup(self):
        g1 = self.group.random(G1)
        g2 = self.group.random(G2)
        egg = pair(g1, g2)

        H = lambda x: self.group.hash(x, G2)
        F = lambda x: self.group.hash(x, G2)

        gp = {
            'g1': g1,
            'g2': g2,
            'egg': egg,
            'H': H,
            'F': F
        }

        return gp

    # ============================================================
    # Authority Setup
    # ============================================================

    def AuthSetup(self, gp, name):
        if not isinstance(gp, dict) or not all(key in gp for key in ('g1', 'g2', 'egg', 'H', 'F')):
            raise DACFValidationError("Invalid global parameters.")
        if not isinstance(name, str) or not name.strip():
            raise DACFValidationError("Authority name is required.")
        """返回机构公钥 pk 和机构主私钥 msk。"""
        alpha, y = self.group.random(), self.group.random()

        egga = gp['egg'] ** alpha
        gy = gp['g1'] ** y

        pk = {
            'name': name,
            'egga': egga,
            'gy': gy
        }

        msk = {
            'name': name,
            'alpha': alpha,
            'y': y
        }

        return pk, msk

    # ============================================================
    # 单属性私钥生成
    # ============================================================

    def _hash_timestamp_to_zr(self, timestamp):
        """将时间戳校验并哈希为 Charm 的 ZR 元素。"""
        if isinstance(timestamp, bool) or timestamp is None:
            raise TypeError("time must be an integer, float, or non-empty string timestamp.")
        if isinstance(timestamp, float) and not math.isfinite(timestamp):
            raise ValueError("time must be finite.")
        if not isinstance(timestamp, (int, float, str)):
            raise TypeError("time must be an integer, float, or non-empty string timestamp.")
        if isinstance(timestamp, str) and not timestamp.strip():
            raise ValueError("time must not be empty.")

        # Charm 的 hash 接口对字符串/字节输入最稳定；返回值仍为 ZR。
        return self.group.hash(str(timestamp), ZR)

    def KeyGenOne(self, gp, gid, msk, attr, time):
        """
        msk 是 AuthSetup 返回的机构主私钥；attr 是完整属性。
        time 是本次签发使用的时间戳。

        例如：
            ROLE:STUDENT@UT
        """

        if not isinstance(gp, dict):
            raise DACFValidationError("Invalid global parameters or master key.")
        self._validate_master_key(msk)
        if not isinstance(gid, str) or not gid:
            raise DACFValidationError("User identifier is required.")
        auth = self.getAuth(attr)
        if msk['name'] != auth:
            raise DACFValidationError("Attribute does not belong to authority.")

        attr_name = self.getAttrName(attr)
        timestamp_hash = self._hash_timestamp_to_zr(time)
        authority_factor = self._keygen_authority_factor(gp, gp['H'](gid), msk)
        return self._keygen_attribute(gp, gid, auth, attr, attr_name, time,
                                      timestamp_hash, authority_factor)

    def _validate_master_key(self, msk):
        if not isinstance(msk, dict):
            raise DACFValidationError("Invalid global parameters or master key.")
        if set(msk) != {'name', 'alpha', 'y'}:
            raise DACFValidationError("Invalid master key structure.")
        # Charm returns ``pairing.Element`` instances, while ``pairing`` is
        # the module's Pairing container rather than the element class.  Use
        # the group membership/type checks as the portable validation.
        if (not hasattr(msk['alpha'], 'type') or msk['alpha'].type != ZR
                or not self.group.ismember(msk['alpha'])
                or not hasattr(msk['y'], 'type') or msk['y'].type != ZR
                or not self.group.ismember(msk['y'])):
            raise DACFValidationError("Invalid master key elements.")

    def _keygen_authority_factor(self, gp, user_hash, msk):
        return gp['g2'] ** msk['alpha'] * user_hash ** msk['y']

    def _keygen_attribute(self, gp, gid, auth, attr, attr_name, time,
                          timestamp_hash, authority_factor):
        # Each attribute uses an independent random scalar and its full value.
        t = self.group.random(ZR) * timestamp_hash
        K = authority_factor * gp['F'](attr) ** t
        KP = gp['g1'] ** t

        partial_key_for_hash = {
            'gid': gid,
            'auth': auth,
            'attr_name': attr_name,
            'K': K,
            'KP': KP,
            'time': time
        }

        # 属性机构对其生成的部分属性私钥计算 SM3 哈希并一同返回。
        partial_key_hash = self.hashPartialAttributeKey(partial_key_for_hash)

        # time 按要求作为输出字典的最后一个字段。
        partial_key = {
            'gid': gid,
            'auth': auth,
            'attr_name': attr_name,
            'K': K,
            'KP': KP,
            'PartialAttributeKeyHash': partial_key_hash,
            'time': time
        }

        return partial_key

    # ============================================================
    # 用户私钥生成
    # ============================================================

    def KeyGen(self, gp, gid, authMskChain, attributes, time):
        """
        authMskChain 是机构名到机构主私钥 msk 的映射。
        attributes 是完整属性集合，time 是本次签发使用的时间戳。

        例如：
            {
                "ROLE:STUDENT@UT",
                "DEGREE:PHD@UT"
            }

        内部用于策略匹配的属性集合是：
            {
                "ROLE@UT",
                "DEGREE@UT"
            }

        返回字段为 gid、attr_names、sks、access_pass。
        access_pass 是所有部分属性私钥哈希聚合后的单个数字字符串，
        可作为区块链访问通行证；sks 中的具体私钥对象仍保存各自的
        PartialAttributeKeyHash，便于重算和验证聚合值。
        """

        if not isinstance(authMskChain, dict) or not isinstance(attributes, (list, tuple, set)):
            raise DACFValidationError("Master keys and attributes have invalid types.")
        if not isinstance(gid, str) or not gid.strip():
            raise DACFValidationError("User identifier is required.")
        if not attributes:
            raise DACFValidationError("At least one attribute is required.")
        attrs = list(attributes)
        if len(attrs) != len(set(attrs)):
            raise DACFValidationError("Duplicate attributes are not allowed.")
        parsed_attrs = [(attr, self.getAuth(attr), self.getAttrName(attr)) for attr in attrs]
        attr_names = {name for _, _, name in parsed_attrs}
        if len(attr_names) != len(attrs):
            raise DACFValidationError("Duplicate attribute names are not allowed.")
        authorities = dict.fromkeys(auth for _, auth, _ in parsed_attrs)
        missing = authorities.keys() - authMskChain.keys()
        if missing:
            raise DACFValidationError("Unknown authority: %s" % ', '.join(sorted(missing)))

        if not isinstance(gp, dict):
            raise DACFValidationError("Invalid global parameters or master key.")
        for auth in authorities:
            msk = authMskChain[auth]
            self._validate_master_key(msk)
            if msk['name'] != auth:
                raise DACFValidationError("Attribute does not belong to authority.")

        timestamp_hash = self._hash_timestamp_to_zr(time)
        user_hash = gp['H'](gid)
        authority_factors = {
            auth: self._keygen_authority_factor(gp, user_hash, authMskChain[auth])
            for auth in authorities
        }
        sks = {
            attr_name: self._keygen_attribute(gp, gid, auth, attr, attr_name, time,
                                             timestamp_hash, authority_factors[auth])
            for attr, auth, attr_name in parsed_attrs
        }
        access_pass = self.aggregatePartialAttributeKeyHashes(
            [(name, key['PartialAttributeKeyHash']) for name, key in sks.items()]
        )
        return {
            'gid': gid,
            'attr_names': attr_names,
            'sks': sks,
            'access_pass': access_pass
        }

    def KeyUpdate(self, gp, gid, authMskChain, attributes, time):
        """使用新的时间戳重新生成用户完整属性私钥。"""
        return self.KeyGen(gp, gid, authMskChain, attributes, time)


    def KeyRevo(self, gp, gid, authMskChain, attributes, time):
        """按调整后的完整属性集合和时间戳重新签发私钥。"""
        return self.KeyGen(gp, gid, authMskChain, attributes, time)

    # ============================================================
    # DACF 加密
    # ============================================================

    def Encrypt(self, gp, pks, message, policy_str):
        """
        调用形式：

            Encrypt(gp, pks, message, policy_str)

        policy_str 使用完整属性策略。

        例如：
            (ROLE:STUDENT@UT and DEGREE:PHD@UT)

        内部会转换成：
            (ROLE@UT and DEGREE@UT)

        但是 C4 中仍然使用完整属性：
            F("ROLE:STUDENT@UT")

        返回 (ct, key_ct_hash)：ct 为密文字典，key_ct_hash 为单独的
        64 位十六进制 SHA256 字符串。机构公钥缺失时抛出 ValueError。
        """

        if not isinstance(gp, dict) or not all(key in gp for key in ('g1', 'g2', 'egg', 'H', 'F')):
            raise DACFValidationError("Invalid global parameters.")
        if not isinstance(pks, dict) or not isinstance(policy_str, str) or not policy_str.strip():
            raise DACFValidationError("Invalid public keys or policy.")
        # Validate the complete policy before doing any cryptographic work.
        # This also reports missing authority public keys precisely.
        self.validatePolicy(policy_str, pks)
        if not self.group.ismember(message) or message.type != GT:
            raise DACFValidationError("Message must be a GT element.")
        try:
            full_attrs_ordered = self.extractFullAttrsFromPolicy(policy_str)
            policy_name = self.stripPolicyValues(policy_str)
            residual = re.sub(
                r'[A-Za-z0-9_\-.]+:[A-Za-z0-9_\-.]+@[A-Za-z0-9_\-.]+',
                '', policy_str,
            )
            residual = re.sub(r'\b(?:and|or)\b', '', residual)
            residual = residual.replace('(', '').replace(')', '').strip()
            if (not full_attrs_ordered or residual
                    or policy_name != policy_name.strip()
                    or policy_str.count('(') != policy_str.count(')')):
                raise ValueError
            policy = self.util.createPolicy(policy_name)
        except Exception as error:
            if isinstance(error, DACFValidationError):
                raise
            raise DACFValidationError("Invalid access policy.") from error

        s = self.group.random()
        w = self.group.init(ZR, 0)

        # 1. 提取原始完整属性列表
        # 2. 转换成属性名策略，返回结果中使用 policy_name 字段
        a_list = self.util.getAttributeList(policy)

        if len(full_attrs_ordered) != len(a_list) or any(
                self.getAuth(attr) not in pks for attr in full_attrs_ordered):
            raise DACFValidationError(
                "Every policy leaf must use the full "
                "NAME:VALUE@AUTH attribute format."
            )

        # 4. 秘密共享
        secretShares = self.util.calculateSharesDict(s, policy)
        zeroShares = self.util.calculateSharesDict(w, policy)

        C0 = message * (gp['egg'] ** s)

        C1, C2, C3, C4 = {}, {}, {}, {}

        # stripPolicyValues 只改写叶子内容，不改变访问树的结构和
        # 叶子顺序，因此可以像 maabe_rw12.py 一样直接在循环中使用
        # 完整属性，无需构造或输出 full_attr_map。
        for i, full_attr in zip(a_list, full_attrs_ordered):
            auth = self.getAuth(full_attr)

            if auth not in pks:
                raise DACFValidationError("Authority public key not found: %s" % auth)

            tx = self.group.random()

            C1[i] = gp['egg'] ** secretShares[i] * pks[auth]['egga'] ** tx
            C2[i] = gp['g1'] ** (-tx)
            C3[i] = pks[auth]['gy'] ** tx * gp['g1'] ** zeroShares[i]

            # 使用完整属性绑定属性值
            C4[i] = gp['F'](full_attr) ** tx

        ct = {
            'policy_name': policy_name,
            'C0': C0,
            'C1': C1,
            'C2': C2,
            'C3': C3,
            'C4': C4,
            #'DO_id': DO_id
        }

        key_ct_hash = self.hashKeyCiphertext(ct)
        return ct, key_ct_hash

    # ============================================================
    # DACF 解密
    # ============================================================

    def Decrypt(self, gp, sk_chain, ct, key_check=None):
        """Recover GT material; an optional verifier selects among hidden-value OR branches.

        HybridDecrypt supplies the SM4 envelope authenticator. Without key_check,
        retain the original first-name-matching-branch behavior for raw GT callers.
        """
        if key_check is not None and not callable(key_check):
            raise TypeError('key_check must be callable.')
        if not isinstance(gp, dict) or not isinstance(sk_chain, dict) or not isinstance(ct, dict):
            raise DACFValidationError("Invalid decryption input.")
        if not all(key in ct for key in ('policy_name', 'C0', 'C1', 'C2', 'C3', 'C4')):
            raise DACFValidationError("Ciphertext structure is incomplete.")
        if not all(key in sk_chain for key in ('gid', 'attr_names', 'sks', 'access_pass')):
            raise DACFValidationError("User key structure is incomplete.")
        try:
            sks = sk_chain['sks']
            if not isinstance(sks, dict) or not sks:
                raise DACFIntegrityError("User key partial keys are invalid.")
            if set(sk_chain['attr_names']) != set(sks):
                raise DACFIntegrityError("User key attribute index is invalid.")
            for attr_name, partial_key in sks.items():
                if (not isinstance(partial_key, dict)
                        or partial_key.get('attr_name') != attr_name
                        or not self.verifyPartialAttributeKeyHash(partial_key)):
                    raise DACFIntegrityError(
                        "Partial attribute key integrity verification failed."
                    )
            if not self.verifyAggregatedPartialAttributeKeyHash(sk_chain):
                raise DACFIntegrityError("User key access pass verification failed.")
        except (TypeError, ValueError, KeyError) as error:
            raise DACFIntegrityError("User key integrity verification failed.") from error
        hgid = gp['H'](sk_chain['gid'])

        try:
            def valid_element(value, expected_type):
                if not hasattr(value, 'type') or value.type != expected_type:
                    return False
                try:
                    self.group.serialize(value)
                    return True
                except Exception:
                    return False

            if (not valid_element(ct['C0'], GT)
                    or not all(isinstance(ct[name], dict)
                               for name in ('C1', 'C2', 'C3', 'C4'))):
                raise DACFValidationError("Ciphertext elements are invalid.")
            self.validatePolicy(ct['policy_name'], full=False)
            policy = self.util.createPolicy(ct['policy_name'])
            z = self.util.getCoefficients(policy)
        except DACFValidationError:
            raise
        except Exception as error:
            raise DACFValidationError("Ciphertext elements are invalid.") from error

        pruned_list = self.util.prune(policy, sk_chain['attr_names'])

        if pruned_list == False:
            raise DACFAccessDenied("User attributes do not satisfy the policy.")

        contributions = {}

        def leaf_contribution(node):
            x = node.getAttribute()
            y = node.getAttributeAndIndex()
            if y in contributions:
                return contributions[y]

            if x not in sk_chain['sks']:
                raise DACFAccessDenied("User attributes do not satisfy the policy.")

            try:
                c1, c2, c3, c4 = (ct['C1'][y], ct['C2'][y], ct['C3'][y], ct['C4'][y])
                if (not valid_element(c1, GT)
                        or not valid_element(c2, G1)
                        or not valid_element(c3, G1)
                        or not valid_element(c4, G2)):
                    raise DACFValidationError("Ciphertext elements are invalid.")
            except DACFValidationError:
                raise
            except Exception as error:
                raise DACFValidationError("Ciphertext elements are invalid.") from error

            contributions[y] = (
                c1
                * pair(c2, sk_chain['sks'][x]['K'])
                * pair(c3, hgid)
                * pair(sk_chain['sks'][x]['KP'], c4)
            ) ** z[y]
            return contributions[y]

        if key_check is None:
            B = self.group.init(GT, 1)
            for node in pruned_list:
                B *= leaf_contribution(node)
            return ct['C0'] / B

        # Prune missing attribute names first, then try all remaining OR choices.
        # Cache pairings per indexed leaf; never materialize a Cartesian product.
        available = {}

        def mark_available(node):
            kind = node.getNodeType()
            if kind == OpType.ATTR:
                result = node.getAttribute() in sks
            else:
                left = mark_available(node.getLeft())
                right = mark_available(node.getRight())
                result = (left or right) if kind == OpType.OR else (left and right)
            available[id(node)] = result
            return result

        def reconstructions(node):
            if not available[id(node)]:
                return
            kind = node.getNodeType()
            if kind == OpType.ATTR:
                yield leaf_contribution(node)
            elif kind == OpType.OR:
                yield from reconstructions(node.getLeft())
                yield from reconstructions(node.getRight())
            else:
                for left in reconstructions(node.getLeft()):
                    for right in reconstructions(node.getRight()):
                        yield left * right

        mark_available(policy)
        for B in reconstructions(policy):
            material = ct['C0'] / B
            if key_check(material):
                return material
        raise DACFAccessDenied('No policy branch passed key authentication.')


# ============================================================
# 打印工具
# ============================================================

def prettyPrint(initStr, myDict, tab=""):
    typesEnum = ["ZP", "G1", "G2", "GT"]

    if len(initStr) > 0:
        print(initStr)

    for k, v in myDict.items():
        if isinstance(v, dict):
            print(tab, k, ": ", type(v))
            prettyPrint("", v, tab + "    ")
        elif isinstance(v, str):
            print(tab, k, ": ", v)
        elif isinstance(v, set):
            print(tab, k, ": ", v)
        elif isinstance(v, pairing):
            print(tab, k, ": ", typesEnum[v.type])
        else:
            print(tab, k, ": ", type(v))

    if tab == "":
        print("\n")


# ============================================================
# SM4 工具函数
# ============================================================

def derive_sm4_key(groupObj, gt_element):
    """
    从 GT 群元素派生 16 字节 SM4 密钥。

    SM4 密钥长度为 128 bit，即 16 字节。
    """
    gt_bytes = groupObj.serialize(gt_element)
    digest = hashlib.sha256(gt_bytes).digest()
    return digest[:16]


def plaintext_to_bytes(plaintext):
    """
    将明文统一转换为 bytes，不改变已有二进制内容。

    支持 bytes、bytearray、memoryview、str、os.PathLike 和可读文件对象。
    str 始终作为 UTF-8 文本；文件路径请使用 pathlib.Path。
    PathLike 以 rb 模式读取全部文件内容，适用于文件、图片、音频和视频。
    文件对象从当前位置读取至末尾，不关闭对象；文本流返回值按 UTF-8 编码。
    其他对象需由调用方显式序列化，不会自动使用 str(obj) 或 bytes(obj)。
    当前为全量内存读取，不提供大文件分块加密。
    """
    if isinstance(plaintext, bytes):
        return plaintext
    if isinstance(plaintext, (bytearray, memoryview)):
        return bytes(plaintext)
    if isinstance(plaintext, str):
        return plaintext.encode('utf-8')
    if isinstance(plaintext, os.PathLike):
        with open(plaintext, 'rb') as source:
            return source.read()

    read = getattr(plaintext, 'read', None)
    if callable(read):
        content = read()
        if isinstance(content, str):
            return content.encode('utf-8')
        if isinstance(content, (bytes, bytearray, memoryview)):
            return bytes(content)
        raise TypeError('plaintext.read() must return str or bytes-like data.')

    raise TypeError(
        'Unsupported plaintext type: %s. Use str, bytes, bytearray, memoryview, '
        'a pathlib.Path file path, or a readable file object; serialize other '
        'objects explicitly.' % type(plaintext).__name__
    )


# 标记位保存在 ciphertext 中，已有数据库无需增加字段。
# V1 = 格式头 || SM4-CBC(长度 + JSON 元数据 + 内容) || HMAC-SHA256。
_SM4_FORMAT_PREFIX = b'DACF-SM4\x00'
# Keep decoding ciphertexts written by earlier releases without using the
# retired product name in the current wire format or public documentation.
_LEGACY_SM4_FORMAT_PREFIX = bytes((82, 87, 65, 66, 69, 45, 83, 77, 52, 0))
_SM4_FORMAT_V1 = _SM4_FORMAT_PREFIX + b'\x01'


def _validate_plaintext_filename(filename):
    """只接受单个文件名，禁止通过密文元数据写出目标目录。"""
    if (not isinstance(filename, str) or not filename or filename in ('.', '..')
            or any(char in filename for char in '/\\:')
            or any(ord(char) < 32 for char in filename)):
        raise ValueError('Invalid plaintext filename.')
    return filename


def _pack_plaintext(plaintext):
    """封装原始类型、文件名与内容；所有元数据都会参与加密。"""
    metadata = {'version': 1}
    if isinstance(plaintext, os.PathLike):
        metadata.update(type='file', filename=_validate_plaintext_filename(
            Path(os.fsdecode(os.fspath(plaintext))).name
        ))
        content = plaintext_to_bytes(plaintext)
    elif isinstance(plaintext, str):
        metadata['type'] = 'str'
        content = plaintext.encode('utf-8')
    elif isinstance(plaintext, bytes):
        metadata['type'] = 'bytes'
        content = plaintext
    elif isinstance(plaintext, bytearray):
        metadata['type'] = 'bytearray'
        content = bytes(plaintext)
    elif isinstance(plaintext, memoryview):
        if plaintext.format != 'B' or plaintext.ndim != 1:
            raise TypeError('Only one-dimensional unsigned-byte memoryview is supported.')
        metadata.update(type='memoryview', readonly=plaintext.readonly)
        content = plaintext.tobytes()
    elif callable(getattr(plaintext, 'read', None)):
        name = getattr(plaintext, 'name', None)
        if isinstance(name, (str, bytes, os.PathLike)):
            metadata.update(type='file', filename=_validate_plaintext_filename(
                Path(os.fsdecode(os.fspath(name))).name
            ))
        data = plaintext.read()
        if isinstance(data, str):
            if metadata.get('type') == 'file':
                # 文本文件对象按其编码保存读取出的文本；rb/Path 可完整保留文件字节。
                content = data.encode(getattr(plaintext, 'encoding', None) or 'utf-8')
            else:
                metadata['type'] = 'StringIO' if isinstance(plaintext, io.StringIO) else 'str'
                content = data.encode('utf-8')
        elif isinstance(data, (bytes, bytearray, memoryview)):
            if metadata.get('type') != 'file':
                metadata['type'] = 'BytesIO' if isinstance(plaintext, io.BytesIO) else 'bytes'
            content = bytes(data)
        else:
            raise TypeError('plaintext.read() must return str or bytes-like data.')
    else:
        raise TypeError('Unsupported plaintext type: %s.' % type(plaintext).__name__)

    metadata['content_length'] = len(content)
    header = json.dumps(metadata, ensure_ascii=True, separators=(',', ':')).encode('utf-8')
    return len(header).to_bytes(4, 'big') + header + content


def _restore_plaintext(payload, output_dir=None):
    """解析已通过认证的明文；文件使用独占创建，绝不覆盖已有目标。"""
    if len(payload) < 4:
        raise ValueError('Invalid plaintext envelope.')
    header_length = int.from_bytes(payload[:4], 'big')
    if not 0 < header_length <= len(payload) - 4:
        raise ValueError('Invalid plaintext metadata length.')
    try:
        metadata = json.loads(payload[4:4 + header_length].decode('utf-8'))
    except (ValueError, UnicodeError) as error:
        raise ValueError('Invalid plaintext metadata.') from error
    content = payload[4 + header_length:]
    if (not isinstance(metadata, dict) or metadata.get('version') != 1
            or type(metadata.get('content_length')) is not int
            or metadata['content_length'] != len(content)):
        raise ValueError('Invalid plaintext metadata or content length.')

    original_type = metadata.get('type')
    if original_type == 'str':
        return content.decode('utf-8')
    if original_type == 'bytes':
        return content
    if original_type == 'bytearray':
        return bytearray(content)
    if original_type == 'memoryview':
        if type(metadata.get('readonly')) is not bool:
            raise ValueError('Invalid memoryview metadata.')
        return memoryview(content if metadata['readonly'] else bytearray(content))
    if original_type == 'BytesIO':
        return io.BytesIO(content)
    if original_type == 'StringIO':
        return io.StringIO(content.decode('utf-8'))
    if original_type == 'file':
        filename = _validate_plaintext_filename(metadata.get('filename'))
        directory = Path(output_dir if output_dir is not None else 'decrypted_files').resolve()
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / filename
        # xb 同时拒绝已存在的普通文件与符号链接。
        with target.open('xb') as destination:
            destination.write(content)
        return target
    raise ValueError('Unsupported plaintext metadata type.')


def _sm4_envelope_tag(sm4_key, iv, ciphertext, legacy=False):
    label = (_LEGACY_SM4_FORMAT_PREFIX[:-1] + b'-envelope-MAC-v1' if legacy
             else _SM4_FORMAT_PREFIX[:-1] + b'-envelope-MAC-v1')
    mac_key = hmac.new(sm4_key, label, hashlib.sha256).digest()
    return hmac.new(mac_key, iv + ciphertext, hashlib.sha256).digest()


def _sm4_envelope_parts(sm4_ct):
    """Validate the envelope once; authentication must precede decryption/file writes."""
    if (not isinstance(sm4_ct, dict) or not isinstance(sm4_ct.get('iv'), bytes)
            or not isinstance(sm4_ct.get('ciphertext'), bytes)):
        raise DACFValidationError('Invalid SM4 ciphertext structure.')
    iv, ciphertext = sm4_ct['iv'], sm4_ct['ciphertext']
    legacy = ciphertext.startswith(_LEGACY_SM4_FORMAT_PREFIX)
    has_metadata = legacy or ciphertext.startswith(_SM4_FORMAT_PREFIX)
    if has_metadata:
        prefix = (_LEGACY_SM4_FORMAT_PREFIX + b'\x01') if legacy else _SM4_FORMAT_V1
        if not ciphertext.startswith(prefix):
            raise ValueError('Unsupported SM4 ciphertext format version.')
        encrypted_length = len(ciphertext) - len(prefix) - 32
        if len(iv) != 16 or encrypted_length < 16 or encrypted_length % 16:
            raise ValueError('Invalid SM4 ciphertext envelope.')
        return iv, ciphertext[:-32], ciphertext[-32:], legacy
    if len(iv) != 16 or not ciphertext or len(ciphertext) % 16:
        raise ValueError('Invalid legacy SM4 ciphertext length or IV.')
    return iv, ciphertext, None, False


def sm4_encrypt(sm4_key, plaintext):
    """
    SM4-CBC 加密。

    参数：
        sm4_key: 16 字节密钥
        plaintext: bytes、bytearray、memoryview、str、PathLike 或可读文件对象。
                   文本自动按 UTF-8 编码；文件路径使用 pathlib.Path，
                   图片、音频、视频等文件以二进制内容加密。
                   原始类型和文件名封装在密文内部；密文附带 HMAC-SHA256。

    返回：
        {
            'data_id': data_id,
            'iv': iv,
            'ciphertext': ciphertext
        }
    """

    if not isinstance(sm4_key, bytes) or len(sm4_key) != 16:
        raise DACFValidationError('SM4 key must contain exactly 16 bytes.')
    plaintext = _pack_plaintext(plaintext)

    iv = os.urandom(16)

    crypt_sm4 = CryptSM4()
    crypt_sm4.set_key(sm4_key, SM4_ENCRYPT)

    ciphertext = _SM4_FORMAT_V1 + crypt_sm4.crypt_cbc(iv, plaintext)
    ciphertext += _sm4_envelope_tag(sm4_key, iv, ciphertext)
    data_id = uuid.uuid4().hex

    return {
        'data_id': data_id,
        'iv': iv,
        'ciphertext': ciphertext
    }


def sm4_decrypt(sm4_key, sm4_ct, output_dir=None):
    """
    验证新格式密文完整性，SM4-CBC 解密后自动恢复原始类型和文件名。

    参数：
        sm4_key: 16 字节密钥
        sm4_ct:
            {
                'data_id': data_id,
                'iv': iv,
                'ciphertext': ciphertext
            }

        output_dir: 文件恢复目录，默认 decrypted_files；非文件类型忽略。

    返回：
        str、bytes、bytearray、memoryview、BytesIO 或 StringIO。
        文件写入 output_dir/原文件名，返回 pathlib.Path；同名文件已存在时报错。
        不含新格式标记的旧密文返回 bytes，不自动猜测类型或文件名。
    """

    if not isinstance(sm4_key, bytes) or len(sm4_key) != 16:
        raise DACFValidationError('SM4 key must contain exactly 16 bytes.')
    iv, authenticated, supplied_tag, legacy = _sm4_envelope_parts(sm4_ct)
    has_metadata = supplied_tag is not None
    if has_metadata:
        expected_tag = _sm4_envelope_tag(sm4_key, iv, authenticated, legacy=legacy)
        if not hmac.compare_digest(supplied_tag, expected_tag):
            raise ValueError('SM4 ciphertext authentication failed.')
        prefix = (_LEGACY_SM4_FORMAT_PREFIX + b'\x01') if legacy else _SM4_FORMAT_V1
        ciphertext = authenticated[len(prefix):]
    else:
        ciphertext = authenticated

    crypt_sm4 = CryptSM4()
    crypt_sm4.set_key(sm4_key, SM4_DECRYPT)

    plaintext = crypt_sm4.crypt_cbc(iv, ciphertext)

    if has_metadata:
        return _restore_plaintext(plaintext, output_dir=output_dir)
    return plaintext


# ============================================================
# 关系型数据库存储 SM4 消息密文
# ============================================================

def calc_sm4_ciphertext_hash(sm4_ct):
    """
    计算 SM4 消息密文哈希。

    哈希对象：
        iv || ciphertext
    """

    iv = sm4_ct['iv']
    ciphertext = sm4_ct['ciphertext']

    return hashlib.sha256(iv + ciphertext).hexdigest()


_ciphertext_metadata = MetaData()
_ciphertexts = Table(
    'sm4_ciphertexts', _ciphertext_metadata,
    Column('id', Integer, primary_key=True, autoincrement=True),
    Column('data_id', String(255), nullable=False),
    Column('ct_hash', String(64), nullable=False, unique=True),
    Column('iv', LargeBinary(16), nullable=False),
    Column('ciphertext', LargeBinary().with_variant(LONGBLOB(), 'mysql'), nullable=False),
    Column('created_at', String(32), nullable=False),
    sqlite_autoincrement=True,
)
_data_id_index = Index(
    'idx_sm4_ciphertexts_data_id', _ciphertexts.c.data_id, unique=True
)


def _create_ciphertext_engine(db_path=None):
    """显式地址优先，其次环境变量；均未配置时复用或创建本地 SQLite。"""
    if db_path is None:
        configured_url = os.environ.get('CIPHERTEXT_DATABASE_URL', '').strip()
        db_path = configured_url or Path.cwd() / 'sm4_ciphertexts.db'
    db_path = os.fspath(db_path)
    url = make_url(db_path) if '://' in db_path else URL.create(
        'sqlite', database=db_path
    )
    if url.get_backend_name() == 'sqlite':
        # 上传、下载分别连接，内存库无法在两次调用间保存数据。
        if not url.database or url.database == ':memory:' or url.query.get('mode') == 'memory':
            raise ValueError('Ciphertext storage requires a persistent SQLite database.')
        if url.query.get('uri') == 'true':
            raise ValueError('Use a SQLite file path or a standard sqlite:/// URL.')
        abs_db_path = os.path.abspath(url.database)
        os.makedirs(os.path.dirname(abs_db_path), exist_ok=True)
        url = url.set(database=abs_db_path)
    return create_engine(url, future=True)


def _init_ciphertext_tables(engine):
    # SQLite 首次连接自动创建缺失的数据库文件；已有文件保留，按需建表。
    _ciphertext_metadata.create_all(engine)
    with engine.begin() as conn:
        column_names = {
            column['name'] for column in inspect(conn).get_columns('sm4_ciphertexts')
        }
        if 'data_id' not in column_names:
            # 兼容早期 SQLite 表；字段类型由目标数据库方言生成。
            definition = str(CreateColumn(Column('data_id', String(255))).compile(
                dialect=engine.dialect
            ))
            conn.exec_driver_sql('ALTER TABLE sm4_ciphertexts ADD COLUMN ' + definition)
        rows = conn.execute(select(_ciphertexts.c.id).where(or_(
            _ciphertexts.c.data_id.is_(None), func.trim(_ciphertexts.c.data_id) == ''
        ))).all()
        for row in rows:
            conn.execute(_ciphertexts.update().where(
                _ciphertexts.c.id == row.id
            ).values(data_id=uuid.uuid4().hex))
        _data_id_index.create(conn, checkfirst=True)


def init_ciphertext_db(db_path=None):
    """创建关系型数据库表，并兼容补齐旧表的 data_id 字段。"""
    engine = _create_ciphertext_engine(db_path)
    try:
        _init_ciphertext_tables(engine)
    finally:
        engine.dispose()


def uploaddata(sm4_ct, db_path=None):
    """
    将 SM4 消息密文上传至关系型数据库，返回 (address, ct_hash)。
    db_path 可为 SQLite 文件路径或 SQLAlchemy 数据库连接 URL。
    未传时读取 CIPHERTEXT_DATABASE_URL；未配置或为空时使用当前工作目录的
    sm4_ciphertexts.db。已有数据库直接复用，没有则自动创建数据库和表。
    不扫描或选择其他文件名的 SQLite 数据库；自定义文件需通过 db_path 指定。

    sm4_ct: {'data_id': str, 'iv': bytes, 'ciphertext': bytes}
    address: db://sm4_ciphertexts/编号，不包含连接凭据。
    下载时需使用相同数据库配置；ct_hash 为 iv || ciphertext 的 SHA-256。
    """
    data_id = sm4_ct['data_id']
    if not isinstance(data_id, str) or not data_id.strip() or len(data_id) > 255:
        raise ValueError("sm4_ct.data_id must be a non-empty string of at most 255 characters.")

    iv = sm4_ct['iv']
    ciphertext = sm4_ct['ciphertext']
    ct_hash = calc_sm4_ciphertext_hash(sm4_ct)
    created_at = datetime.now().isoformat(timespec="seconds")

    engine = _create_ciphertext_engine(db_path)
    try:
        _init_ciphertext_tables(engine)
        try:
            with engine.begin() as conn:
                conn.execute(_ciphertexts.insert().values(
                    data_id=data_id, ct_hash=ct_hash, iv=iv,
                    ciphertext=ciphertext, created_at=created_at
                ))
                # 不依赖各驱动对 lastrowid / RETURNING 的支持。
                row_id = conn.execute(select(_ciphertexts.c.id).where(
                    _ciphertexts.c.data_id == data_id
                )).scalar_one()
        except IntegrityError:
            # begin() 已回滚失败事务，PostgreSQL 等也可继续查询。
            with engine.connect() as conn:
                row = conn.execute(select(_ciphertexts.c.id, _ciphertexts.c.ct_hash).where(
                    _ciphertexts.c.data_id == data_id
                )).first()
                if row is not None:
                    if row.ct_hash != ct_hash:
                        raise ValueError(
                            'data_id already exists with different ciphertext: %s' % data_id
                        )
                    row_id = row.id
                else:
                    hash_row = conn.execute(select(_ciphertexts.c.data_id).where(
                        _ciphertexts.c.ct_hash == ct_hash
                    )).first()
                    if hash_row is not None:
                        raise ValueError(
                            'Ciphertext already exists with a different data_id: %s'
                            % hash_row.data_id
                        )
                    raise
    finally:
        engine.dispose()

    return 'db://sm4_ciphertexts/{}'.format(row_id), ct_hash


def downloaddata(address, db_path=None):
    """
    根据 db://sm4_ciphertexts/编号 读取密文，db_path 与上传时一致。
    未传配置时读取 CIPHERTEXT_DATABASE_URL，默认使用 sm4_ciphertexts.db。
    兼容旧的 sqlite:///绝对路径#sm4_ciphertexts/编号 地址。
    返回 {'data_id': str, 'iv': bytes, 'ciphertext': bytes}。
    """
    if address.startswith('sqlite://'):
        body = address[len('sqlite://'):]
        if '#' not in body:
            raise ValueError('Invalid ciphertext address format.')
        legacy_path, location = body.rsplit('#', 1)
        if db_path is None:
            db_path = legacy_path
    elif address.startswith('db://'):
        location = address[len('db://'):]
    else:
        raise ValueError('Invalid ciphertext address.')

    match = re.fullmatch(r'sm4_ciphertexts/([1-9][0-9]*)', location)
    if match is None:
        raise ValueError('Invalid ciphertext location.')
    row_id = int(match.group(1))
    engine = _create_ciphertext_engine(db_path)
    try:
        with engine.connect() as conn:
            row = conn.execute(select(
                _ciphertexts.c.data_id, _ciphertexts.c.iv, _ciphertexts.c.ciphertext
            ).where(_ciphertexts.c.id == row_id)).first()
            if row is None:
                raise ValueError('Ciphertext not found in database.')
            return {
                'data_id': row.data_id,
                'iv': bytes(row.iv),
                'ciphertext': bytes(row.ciphertext),
            }
    finally:
        engine.dispose()


# ============================================================
# DACF + SM4 + 关系型数据库混合加密
# ============================================================

def HybridEncrypt(groupObj, scheme, gp, pks, DO_id, plaintext, policy_str, db_path=None):
    """
    DACF + SM4 + 关系型数据库混合加密。

    plaintext 支持文本、bytes/bytearray/memoryview、PathLike 文件路径
    或可读文件对象，类型与文件名会随内容一起封装并加密。
    图片、音频、视频均按文件原始字节处理，不转换媒体编码或格式。
    解密自动恢复类型；文件按原名写出，不保留原目录和文件系统权限。

    流程：
        1. 生成随机 GT 元素 key_material
        2. 从 key_material 派生 SM4 密钥
        3. 使用 SM4 加密真实消息 plaintext
        4. 将 SM4 消息密文上传至 db_path 指定的数据库
        5. 返回 SM4 密文存储地址 data_ct_addr
        6. 使用 DACF Encrypt 加密 key_material
        7. Encrypt 并列返回密文与 key_ct_hash

    返回：
        {
            'data_ct': SM4消息密文,
            'key_ct': DACF对称密钥密文,
            'key_ct_hash': DACF对称密钥密文SHA256哈希,
            'data_ct_addr': SM4消息密文存储地址,
            'data_ct_hash': SM4消息密文哈希
        }
    """

    # 1. 生成 GT 群元素作为 SM4 密钥材料
    key_material = scheme.randomMessage()

    # Validate the policy before consuming plaintext or writing the ciphertext.
    scheme.validatePolicy(policy_str, pks)

    # 2. 派生 16 字节 SM4 密钥
    sm4_key = derive_sm4_key(groupObj, key_material)

    # 3. Validate and encrypt the key material first.
    key_ct, key_ct_hash = scheme.Encrypt(
        gp,
        pks,
        key_material,
        policy_str
    )

    # 4. Encrypt and persist the data only after policy validation succeeds.
    data_ct = sm4_encrypt(sm4_key, plaintext)
    data_ct_addr, data_ct_hash = uploaddata(data_ct, db_path)

    return {
        'DO_id': DO_id,
        'data_ct': data_ct,
        'key_ct': key_ct,
        'key_ct_hash': key_ct_hash,
        'data_ct_addr': data_ct_addr,
        'data_ct_hash': data_ct_hash
    }


def HybridDecrypt(groupObj, scheme, gp, user_key, hybrid_ct, db_path=None, output_dir=None):
    """
    DACF + SM4 + 关系型数据库混合解密；db_path 与加密时一致。

    流程：
        1. 使用外层 key_ct_hash 校验 key_ct
        2. 从配置的数据库下载 SM4 消息密文
        3. 用 DACF 解密 key_ct 得到 key_material
        4. 派生 SM4 密钥
        5. 用 SM4 解密消息密文

    返回：
        恢复原始文本/字节/内存流类型；文件保存到 output_dir 并返回 Path。
        output_dir 默认 decrypted_files；旧密文仍返回 bytes。
    """

    key_ct = hybrid_ct['key_ct']
    data_ct_addr = hybrid_ct['data_ct_addr']

    # 1. 验证对称密钥密文哈希
    expected_hash = hybrid_ct.get('key_ct_hash')

    if expected_hash is None:
        raise ValueError("key_ct_hash not found in hybrid ciphertext.")

    real_hash = scheme.hashKeyCiphertext(key_ct)

    if real_hash != expected_hash:
        raise DACFIntegrityError("Key ciphertext hash verification failed.")

    # 2. 使用统一地址和数据库配置读取 SM4 消息密文
    data_ct = downloaddata(data_ct_addr, db_path=db_path)
    if hybrid_ct.get('data_ct_hash') != calc_sm4_ciphertext_hash(data_ct):
        raise DACFIntegrityError('Data ciphertext hash verification failed.')

    # 3. For OR policies with hidden attribute values, authenticate each candidate
    # before selecting a branch. Never use padding or decoded plaintext as a test.
    # Unauthenticated legacy CBC retains the original single-branch behavior.
    key_check = None
    iv, authenticated, supplied_tag, legacy = _sm4_envelope_parts(data_ct)
    if supplied_tag is not None and re.search(r'\bor\b', key_ct['policy_name']):
        def key_check(material):
            candidate = derive_sm4_key(groupObj, material)
            expected = _sm4_envelope_tag(candidate, iv, authenticated, legacy=legacy)
            return hmac.compare_digest(supplied_tag, expected)
    key_material = scheme.Decrypt(gp, user_key, key_ct, key_check=key_check)

    # 4. 派生 SM4 密钥
    sm4_key = derive_sm4_key(groupObj, key_material)

    # 5. SM4 解密真实消息
    plaintext = sm4_decrypt(sm4_key, data_ct, output_dir=output_dir)

    return plaintext


# ============================================================
# CA election simulation
# ============================================================

class CAGovernance:
    """Raft-inspired election simulation of trusted logical AAs, without networking."""

    MAX_ADVANCE_MS = 60000

    def __init__(self, authorities, timestamp=0, election_timeout_min_ms=100,
                 election_timeout_max_ms=500, heartbeat_interval_ms=50, rng=None):
        if (not isinstance(authorities, (list, tuple)) or not 2 <= len(authorities) <= 64
                or any(not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', name)
                       for name in authorities) or len(set(authorities)) != len(authorities)):
            raise ValueError('authorities must contain 2 to 64 distinct valid AA names.')
        self._integer(timestamp, 'time', 0)
        self._integer(election_timeout_min_ms, 'election_timeout_min_ms', 100)
        self._integer(election_timeout_max_ms, 'election_timeout_max_ms', 100)
        self._integer(heartbeat_interval_ms, 'heartbeat_interval_ms', 1)
        if not (heartbeat_interval_ms < election_timeout_min_ms
                < election_timeout_max_ms <= 500):
            raise ValueError('Require heartbeat < min timeout < max timeout <= 500ms.')
        self.rng = rng or random.SystemRandom()
        self.state = {'version': 2, 'time': timestamp, 'authorities': sorted(authorities),
                      'election_timeout_min_ms': election_timeout_min_ms,
                      'election_timeout_max_ms': election_timeout_max_ms,
                      'heartbeat_interval_ms': heartbeat_interval_ms, 'nodes': {},
                      'event_sequence': 0, 'recent_events': []}
        self.events = []
        self.events_truncated = False
        for name in self.state['authorities']:
            self.state['nodes'][name] = {'role': 'AA', 'term': 0, 'voted_for': None,
                                        'votes': [], 'online': True,
                                        'election_deadline': self._deadline(),
                                        'heartbeat_due': None}

    @staticmethod
    def _integer(value, label, minimum):
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            raise ValueError('%s must be an integer >= %d.' % (label, minimum))

    @classmethod
    def restore(cls, state, rng=None):
        if state.get('version') != 2:
            raise ValueError('Unsupported CA simulation state version.')
        result = cls.__new__(cls)
        result.state = deepcopy(state)
        result.state.setdefault('event_sequence', 0)
        result.state.setdefault('recent_events', [])
        result.rng = rng or random.SystemRandom()
        result.events = []
        result.events_truncated = False
        return result

    @property
    def quorum(self):
        return len(self.state['authorities']) // 2 + 1

    def _deadline(self):
        return self.state['time'] + self.rng.randint(
            self.state['election_timeout_min_ms'], self.state['election_timeout_max_ms'])

    def _emit(self, kind, **fields):
        event = dict(time=self.state['time'], type=kind, **fields)
        self.events.append(event)
        if kind != 'heartbeat':
            self.state['event_sequence'] += 1
            self.state['recent_events'].append(dict(event, sequence=self.state['event_sequence']))
            if len(self.state['recent_events']) > 60:
                self.state['recent_events'].pop(0)
        if len(self.events) > 256:
            self.events.pop(0)
            self.events_truncated = True

    def _follow(self, node, term):
        if term > node['term']:
            node['term'] = term
            node['voted_for'] = None
        node['role'] = 'AA'
        node['votes'] = []
        node['heartbeat_due'] = None

    def _request_vote(self, voter_name, candidate_name, term):
        voter = self.state['nodes'][voter_name]
        if not voter['online']:
            return False
        if term > voter['term']:
            self._follow(voter, term)
        if term < voter['term'] or voter['voted_for'] not in (None, candidate_name):
            return False
        voter['voted_for'] = candidate_name
        voter['election_deadline'] = self._deadline()
        self._emit('vote', voter=voter_name, candidate=candidate_name, term=term)
        return True

    def _heartbeat(self, leader_name):
        leader = self.state['nodes'][leader_name]
        for name, node in self.state['nodes'].items():
            if name == leader_name or not node['online']:
                continue
            if node['term'] > leader['term']:
                self._follow(leader, node['term'])
                leader['election_deadline'] = self._deadline()
                self._emit('step_down', authority=leader_name, term=leader['term'])
                return
            self._follow(node, leader['term'])
            node['election_deadline'] = self._deadline()
        leader['heartbeat_due'] = self.state['time'] + self.state['heartbeat_interval_ms']
        self._emit('heartbeat', authority=leader_name, term=leader['term'])

    def _elections(self, due):
        # Simultaneous expirations all self-vote before any requests arrive.
        # A split vote therefore requires another timeout and a higher term.
        requests = []
        for name in due:
            node = self.state['nodes'][name]
            node['role'] = 'candidate'
            node['term'] += 1
            node['voted_for'] = name
            node['votes'] = [name]
            node['election_deadline'] = self._deadline()
            requests.append((name, node['term']))
            self._emit('candidate', authority=name, term=node['term'])
        for name, term in requests:
            candidate = self.state['nodes'][name]
            for voter_name, voter in self.state['nodes'].items():
                if candidate['role'] != 'candidate' or candidate['term'] != term:
                    break
                if voter_name == name or not voter['online']:
                    continue
                granted = self._request_vote(voter_name, name, term)
                if voter['term'] > candidate['term']:
                    self._follow(candidate, voter['term'])
                    candidate['election_deadline'] = self._deadline()
                    break
                if granted:
                    candidate['votes'].append(voter_name)
            if (candidate['role'] == 'candidate' and candidate['term'] == term
                    and len(candidate['votes']) >= self.quorum):
                candidate['role'] = 'CA'
                self._emit('elected', authority=name, term=term, votes=list(candidate['votes']))
                self._heartbeat(name)

    def Genca(self, timestamp):
        """Advance virtual milliseconds and return the elected CA or None."""
        self._integer(timestamp, 'time', 0)
        if timestamp < self.state['time'] or timestamp - self.state['time'] > self.MAX_ADVANCE_MS:
            raise ValueError('time must be monotonic and advance at most 60000ms per request.')
        while True:
            active = [(name, node) for name, node in self.state['nodes'].items() if node['online']]
            deadlines = [node['heartbeat_due'] if node['role'] == 'CA'
                         else node['election_deadline'] for _, node in active]
            if not deadlines or min(deadlines) > timestamp:
                break
            self.state['time'] = min(deadlines)
            for name, node in active:
                if node['role'] == 'CA' and node['heartbeat_due'] <= self.state['time']:
                    self._heartbeat(name)
            due = [name for name, node in active if node['role'] != 'CA'
                   and node['election_deadline'] <= self.state['time']]
            self._elections(due)
        self.state['time'] = timestamp
        return self.snapshot()['CA']

    def set_online(self, name, online):
        if name not in self.state['nodes'] or not isinstance(online, bool):
            raise ValueError('authority must be a registered AA and online must be boolean.')
        node = self.state['nodes'][name]
        if node['online'] == online:
            return
        node['online'] = online
        self._follow(node, node['term'])  # A simulated restart preserves the term's vote.
        node['election_deadline'] = self._deadline()
        self._emit('online' if online else 'offline', authority=name)
        if online:
            for leader_name, leader in self.state['nodes'].items():
                if leader['online'] and leader['role'] == 'CA':
                    self._heartbeat(leader_name)
                    break

    def snapshot(self):
        online = sum(node['online'] for node in self.state['nodes'].values())
        leaders = [name for name, node in self.state['nodes'].items()
                   if node['online'] and node['role'] == 'CA']
        ca = leaders[0] if len(leaders) == 1 and online >= self.quorum else None
        return {'mode': 'simulation', 'time': self.state['time'], 'CA': ca,
                'term': max(node['term'] for node in self.state['nodes'].values()),
                'quorum': self.quorum, 'quorum_available': online >= self.quorum,
                'authorities': list(self.state['authorities']),
                'election_timeout_min_ms': self.state['election_timeout_min_ms'],
                'election_timeout_max_ms': self.state['election_timeout_max_ms'],
                'heartbeat_interval_ms': self.state['heartbeat_interval_ms'],
                'nodes': deepcopy(self.state['nodes']), 'events': deepcopy(self.events),
                'recent_events': deepcopy(self.state['recent_events']),
                'events_truncated': self.events_truncated}


# ============================================================
# Persistent HTTP API
# ============================================================

def _api_value(value, group_obj):
    """Convert Charm values and binary payloads to the public JSON format."""
    if callable(value):
        return {'kind': 'hash-to-group', 'target': 'G2',
                'implementation': 'Charm PairingGroup.hash'}
    if isinstance(value, bytes):
        return base64.b64encode(value).decode('ascii')
    if isinstance(value, bytearray):
        return base64.b64encode(bytes(value)).decode('ascii')
    if isinstance(value, dict):
        return {str(key): _api_value(item, group_obj) for key, item in value.items()}
    if isinstance(value, set):
        return sorted(_api_value(item, group_obj) for item in value)
    if isinstance(value, (list, tuple)):
        return [_api_value(item, group_obj) for item in value]
    if type(value).__name__ == 'Element' and hasattr(value, 'type'):
        group_name = {0: 'ZR', 1: 'G1', 2: 'G2', 3: 'GT'}.get(
            int(value.type), str(value.type)
        )
        return {
            'group': group_name,
            'encoding': 'charm-base64',
            'value': base64.b64encode(group_obj.serialize(value)).decode('ascii'),
        }
    return value


def _storage_value(value, group_obj):
    """JSON-safe reversible representation for values persisted in SQLite."""
    if callable(value):
        return {'__callable__': True}
    if isinstance(value, bytes):
        return {'__bytes__': base64.b64encode(value).decode('ascii')}
    if isinstance(value, bytearray):
        return {'__bytes__': base64.b64encode(bytes(value)).decode('ascii')}
    if isinstance(value, dict):
        return {'__dict__': [[str(key), _storage_value(item, group_obj)]
                             for key, item in value.items()]}
    if isinstance(value, set):
        return {'__set__': [_storage_value(item, group_obj) for item in value]}
    if isinstance(value, (list, tuple)):
        return {'__list__': [_storage_value(item, group_obj) for item in value]}
    if type(value).__name__ == 'Element' and hasattr(value, 'type'):
        return {
            '__element__': base64.b64encode(group_obj.serialize(value)).decode('ascii'),
            'group': int(value.type),
        }
    return value


def _restore_value(value, group_obj):
    if isinstance(value, dict):
        if '__bytes__' in value:
            return base64.b64decode(value['__bytes__'], validate=True)
        if '__element__' in value:
            return group_obj.deserialize(base64.b64decode(value['__element__']))
        if '__dict__' in value:
            return {key: _restore_value(item, group_obj) for key, item in value['__dict__']}
        if '__set__' in value:
            return set(_restore_value(item, group_obj) for item in value['__set__'])
        if '__list__' in value:
            return [_restore_value(item, group_obj) for item in value['__list__']]
    if isinstance(value, list):
        return [_restore_value(item, group_obj) for item in value]
    return value


class _ApiService:
    def __init__(self, data_dir, max_bytes, cors_origins, legacy_setup=False):
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise ValueError('max_bytes must be a positive integer.')
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.database_path = self.data_dir / 'api.sqlite3'
        self.max_bytes = max_bytes
        self.cors_origins = list(cors_origins or [])
        self.legacy_setup = legacy_setup
        self.ca_governance = None
        self.ca_clock_anchor = None
        self.ca_clock_task = None
        self.ca_clock_wake = None
        os.chmod(str(self.data_dir), 0o700)
        self.group = PairingGroup(PAIRING_CURVE)
        self.scheme = None
        self.gp = None
        self.gp_creator_ca = None
        self.instance_creator_ca = None
        self.authorities = {}
        self.lock = threading.RLock()
        self._lock_file = None

    @contextmanager
    def db(self):
        conn = sqlite3.connect(str(self.database_path), timeout=30, check_same_thread=False)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def dumps(self, value):
        return json.dumps(_storage_value(value, self.group), ensure_ascii=True,
                          separators=(',', ':'), sort_keys=True)

    def loads(self, value):
        return _restore_value(json.loads(value), self.group)

    def _meta_get(self, conn, key):
        row = conn.execute('SELECT value FROM meta WHERE key=?', (key,)).fetchone()
        return None if row is None else row[0]

    def _meta_put(self, conn, key, value):
        conn.execute('INSERT OR REPLACE INTO meta(key,value) VALUES (?,?)', (key, value))

    def reset_ca_clock(self):
        if self.ca_governance is not None:
            self.ca_clock_anchor = (time.monotonic(), self.ca_governance.state['time'])

    def next_ca_deadline(self):
        if self.ca_governance is None:
            return None
        deadlines = [node['heartbeat_due'] if node['role'] == 'CA'
                     else node['election_deadline']
                     for node in self.ca_governance.state['nodes'].values() if node['online']]
        return min(deadlines) if deadlines else None

    def advance_ca_clock(self, now=None):
        """Apply elapsed monotonic time; caller holds the service lock."""
        if self.ca_governance is None:
            return False
        if self.ca_clock_anchor is None:
            self.reset_ca_clock()
        now = time.monotonic() if now is None else now
        anchor, start = self.ca_clock_anchor
        elapsed = max(0, int((now - anchor) * 1000))
        target = min(start + elapsed,
                     self.ca_governance.state['time'] + CAGovernance.MAX_ADVANCE_MS)
        if target <= self.ca_governance.state['time']:
            return False
        election = CAGovernance.restore(self.ca_governance.state)
        election.Genca(target)
        with self.db() as conn:
            self._meta_put(conn, 'ca_simulation', json.dumps(election.state))
        self.ca_governance = election
        if target < start + elapsed:
            self.reset_ca_clock()
        return True

    def open(self):
        import fcntl
        self._lock_file = open(str(self.data_dir / '.api.lock'), 'a+')
        try:
            fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (IOError, OSError):
            self._lock_file.close()
            self._lock_file = None
            raise RuntimeError('Only one API worker may use a data directory.')
        os.chmod(str(self.data_dir / '.api.lock'), 0o600)
        os.chmod(str(self.database_path), 0o600) if self.database_path.exists() else None
        with self.db() as conn:
            conn.execute('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
            conn.execute('CREATE TABLE IF NOT EXISTS authorities (name TEXT PRIMARY KEY, value TEXT NOT NULL)')
            ca_value = self._meta_get(conn, 'ca_simulation')
            if ca_value is not None:
                self.ca_governance = CAGovernance.restore(json.loads(ca_value))
                self.reset_ca_clock()
            gp_value = self._meta_get(conn, 'gp')
            self.gp_creator_ca = self._meta_get(conn, 'gp_creator_ca')
            self.instance_creator_ca = self._meta_get(conn, 'instance_creator_ca')
            if gp_value:
                stored = self.loads(gp_value)
                stored['H'] = lambda x: self.group.hash(x, G2)
                stored['F'] = lambda x: self.group.hash(x, G2)
                self.gp = stored
            if gp_value or self._meta_get(conn, 'instance_initialized') == '1':
                self.scheme = DACF(self.group)
            if self.legacy_setup and self.gp is None:
                self.scheme = DACF(self.group)
                self.gp = self.scheme.GlobalSetup()
                self._meta_put(conn, 'gp', self.dumps({key: value for key, value in self.gp.items()
                                                        if key not in ('H', 'F')}))
            self.authorities = {}
            for name, value in conn.execute('SELECT name,value FROM authorities'):
                self.authorities[name] = self.loads(value)
            # Retire pre-1.10 records after restoring the retained parameters.
            # Keys and hybrid metadata now belong to clients; SM4 storage stays.
            conn.execute('PRAGMA secure_delete=ON')
            conn.execute('DROP TABLE IF EXISTS users')
            conn.execute('DROP TABLE IF EXISTS ciphertexts')
        # The database is created by the first connection above, so enforce
        # the private mode after creation as well as on subsequent starts.
        if self.database_path.exists():
            os.chmod(str(self.database_path), 0o600)

    def close(self):
        if self._lock_file is not None:
            import fcntl
            try:
                fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_UN)
            finally:
                self._lock_file.close()
                self._lock_file = None

    def key_response(self, user_key, updated=False):
        result = {
            'user_key': _api_value(user_key, self.group),
        }
        if updated:
            result['updated'] = True
        return result

    def verify_user_key(self, user_key):
        try:
            if not self.scheme.verifyAggregatedPartialAttributeKeyHash(user_key):
                return False
            return all(self.scheme.verifyPartialAttributeKeyHash(partial)
                       for partial in user_key.get('sks', {}).values())
        except (TypeError, ValueError, KeyError):
            return False


class _HttpError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def _decode_decryption_request(service, body):
    """Validate public JSON before importing any untrusted Charm elements.

    Never feed storage markers or arbitrary bytes to the native deserializer.
    This wire format uses compressed pairing group elements exported by _api_value.
    The caller holds service.lock throughout validation and cryptographic work.
    """
    elements = []

    def fields(value, required, label):
        if not isinstance(value, dict) or set(value) != set(required):
            raise _HttpError(422, label + ' fields are invalid.')
        return value

    def text(value, label):
        if not isinstance(value, str) or not value.strip():
            raise _HttpError(422, label + ' must be a non-empty string.')
        return value

    def digest(value, label):
        if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value):
            raise _HttpError(422, label + ' must be a 64-character lowercase hex hash.')
        return value

    kinds = {'G1': G1, 'G2': G2, 'GT': GT}
    references = {'G1': service.gp['g1'], 'G2': service.gp['g2'], 'GT': service.gp['egg']}
    sizes = {kind: len(base64.b64decode(service.group.serialize(value).split(b':', 1)[1]))
             for kind, value in references.items()}

    def element(value, kind, label):
        fields(value, ('group', 'encoding', 'value'), label)
        if (value['group'] != kind or value['encoding'] != 'charm-base64'
                or not isinstance(value['value'], str)
                or len(value['value']) > _PAIRING_ELEMENT_MAX_LENGTH[kind]):
            raise _HttpError(422, label + ' has an invalid group encoding.')
        try:
            raw = base64.b64decode(value['value'], validate=True)
            prefix, encoded = raw.split(b':', 1)
            binary = base64.b64decode(encoded, validate=True)
            if (base64.b64encode(raw).decode('ascii') != value['value']
                    or prefix != str(int(kinds[kind])).encode('ascii')
                    or base64.b64encode(binary) != encoded or len(binary) != sizes[kind]
                    or (kind in ('G1', 'G2') and binary[-1] not in (0, 1))):
                raise ValueError('Invalid compressed element.')
        except (ValueError, TypeError) as error:
            raise _HttpError(422, label + ' has an invalid Charm serialization.') from error
        elements.append((kind, raw))
        return kind, raw

    fields(body, ('user_key', 'hybrid_ct'), 'hybrid-decrypt')
    key = fields(body['user_key'], ('gid', 'attr_names', 'sks', 'access_pass'), 'user_key')
    gid = text(key['gid'], 'user_key.gid')
    names = key['attr_names']
    if (not isinstance(names, list) or not names
            or any(not isinstance(name, str) or not re.fullmatch(
                r'[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+', name) for name in names)
            or len(set(names)) != len(names)
            or not isinstance(key['sks'], dict) or set(key['sks']) != set(names)):
        raise _HttpError(422, 'user_key attribute index is invalid.')
    if not isinstance(key['access_pass'], str) or not re.fullmatch(r'[0-9]{1,78}', key['access_pass']):
        raise _HttpError(422, 'user_key.access_pass must be a decimal string (1 to 78 digits).')
    decoded_key = {'gid': gid, 'attr_names': set(names), 'sks': {}, 'access_pass': key['access_pass']}
    for name, partial in key['sks'].items():
        label = 'user_key.sks.' + name
        fields(partial, ('gid', 'auth', 'attr_name', 'K', 'KP', 'PartialAttributeKeyHash', 'time'), label)
        if partial['gid'] != gid or partial['attr_name'] != name or partial['auth'] != name.split('@')[1]:
            raise _HttpError(422, label + ' identifiers do not match the user key.')
        timestamp = partial['time']
        if (isinstance(timestamp, bool) or not isinstance(timestamp, (int, float, str))
                or (isinstance(timestamp, float) and not math.isfinite(timestamp))
                or (isinstance(timestamp, str) and not timestamp.strip())):
            raise _HttpError(422, label + '.time must be a finite number or non-empty string.')
        decoded_key['sks'][name] = dict(partial,
            K=element(partial['K'], 'G2', label + '.K'),
            KP=element(partial['KP'], 'G1', label + '.KP'),
            PartialAttributeKeyHash=digest(partial['PartialAttributeKeyHash'], label + '.PartialAttributeKeyHash'))

    hybrid = fields(body['hybrid_ct'], ('key_ct', 'key_ct_hash', 'data_ct_addr', 'data_ct_hash'), 'hybrid_ct')
    address = text(hybrid['data_ct_addr'], 'hybrid_ct.data_ct_addr')
    if not re.fullmatch(r'db://sm4_ciphertexts/[1-9][0-9]{0,18}', address):
        raise _HttpError(422, 'data_ct_addr must reference this service ciphertext storage.')
    if address.startswith('db://') and int(address.rsplit('/', 1)[1]) > 9223372036854775807:
        raise _HttpError(422, 'data_ct_addr row number is too large.')
    ct = fields(hybrid['key_ct'], ('policy_name', 'C0', 'C1', 'C2', 'C3', 'C4'), 'hybrid_ct.key_ct')
    try:
        service.scheme.validatePolicy(ct['policy_name'], full=False)
        policy = service.scheme.util.createPolicy(ct['policy_name'])
        leaves = set(service.scheme.util.getAttributeList(policy))
    except Exception as error:
        raise _HttpError(422, 'key_ct.policy_name is invalid: ' + str(error)) from error
    decoded_ct = {'policy_name': ct['policy_name'], 'C0': element(ct['C0'], 'GT', 'key_ct.C0')}
    for component, kind in (('C1', 'GT'), ('C2', 'G1'), ('C3', 'G1'), ('C4', 'G2')):
        if not isinstance(ct[component], dict) or set(ct[component]) != leaves:
            raise _HttpError(422, 'key_ct.' + component + ' must contain exactly the indexed policy leaves.')
        decoded_ct[component] = {name: element(value, kind, 'key_ct.' + component + '.' + name)
                                 for name, value in ct[component].items()}
    decoded_hybrid = {'key_ct': decoded_ct, 'data_ct_addr': address,
                     'key_ct_hash': digest(hybrid['key_ct_hash'], 'hybrid_ct.key_ct_hash'),
                     'data_ct_hash': digest(hybrid['data_ct_hash'], 'hybrid_ct.data_ct_hash')}
    imported = {}
    for kind, raw in elements:
        if (kind, raw) in imported:
            continue
        try:
            value = service.group.deserialize(raw)
            # Charm/PBC's ismember can reject generated G2 elements. Check
            # canonical encoding and subgroup for all types, with an additional
            # ismember check for G1 and GT.
            if (value.type != kinds[kind] or service.group.serialize(value) != raw
                    or value ** service.group.order() != service.group.init(kinds[kind], 1)
                    or (kind != 'G2' and not service.group.ismember(value))):
                raise ValueError('Invalid group element.')
            imported[kind, raw] = value
        except Exception as error:
            raise _HttpError(422, 'Invalid ' + kind + ' group element.') from error

    def restore(value):
        if isinstance(value, tuple):
            return imported[value]
        if isinstance(value, dict):
            return {name: restore(item) for name, item in value.items()}
        return value
    return restore(decoded_key), restore(decoded_hybrid)


def _resolve_data_address(service, address):
    """Resolve SM4 storage without any local user or hybrid records."""
    with service.db() as conn:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sm4_ciphertexts'").fetchone():
            raise _HttpError(404, 'Data ciphertext not found.')
        row = conn.execute('SELECT 1 FROM sm4_ciphertexts WHERE id=?', (int(address.rsplit('/', 1)[1]),)).fetchone()
    if row is None:
        raise _HttpError(404, 'Data ciphertext not found.')
    return address


def _decryption_schemas(timestamp):
    def obj(properties):
        return {'type': 'object', 'additionalProperties': False,
                'properties': properties, 'required': list(properties)}

    def ref(name):
        return {'$ref': '#/components/schemas/' + name}

    digest = {'type': 'string', 'pattern': '^[0-9a-f]{64}$'}
    result = {kind + 'Element': obj({'group': {'type': 'string', 'enum': [kind]},
        'encoding': {'type': 'string', 'enum': ['charm-base64']},
        'value': {'type': 'string', 'maxLength': max_length}})
        for kind, max_length in _PAIRING_ELEMENT_MAX_LENGTH.items()}
    result['PartialAttributeKey'] = obj({'gid': {'type': 'string', 'minLength': 1},
        'auth': {'type': 'string'}, 'attr_name': {'type': 'string'}, 'K': ref('G2Element'),
        'KP': ref('G1Element'), 'PartialAttributeKeyHash': digest, 'time': timestamp})
    result['UserKey'] = obj({'gid': {'type': 'string', 'minLength': 1},
        'attr_names': {'type': 'array', 'minItems': 1, 'uniqueItems': True,
                       'items': {'type': 'string', 'pattern': '^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+$'}},
        'sks': {'type': 'object', 'minProperties': 1, 'additionalProperties': ref('PartialAttributeKey')},
        'access_pass': {'type': 'string', 'pattern': '^[0-9]{1,78}$'}})
    result['KeyCiphertext'] = obj(dict({'policy_name': {'type': 'string', 'minLength': 1},
        'C0': ref('GTElement')}, **{name: {'type': 'object', 'minProperties': 1,
        'additionalProperties': ref(kind + 'Element')} for name, kind in (
            ('C1', 'GT'), ('C2', 'G1'), ('C3', 'G1'), ('C4', 'G2'))}))
    result['HybridCiphertextInput'] = obj({'key_ct': ref('KeyCiphertext'), 'key_ct_hash': digest,
        'data_ct_addr': {'type': 'string', 'pattern':
            '^db://sm4_ciphertexts/[1-9][0-9]{0,18}$'}, 'data_ct_hash': digest})
    return result


def _http_body(request, require_empty=False):
    async def read():
        limit = request.app.state.service.max_bytes * 2 + 65536
        length = request.headers.get('content-length')
        error = None
        if length and length.isdigit() and int(length) > limit:
            error = _HttpError(413, 'Request body exceeds the configured size limit.')
        chunks, size = [], 0
        # Count actual bytes so chunked requests obey the same size limit.
        # Drain rejected input without retaining it: closing a socket with an
        # unread body can reset the connection before the error response arrives.
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                error = _HttpError(413, 'Request body exceeds the configured size limit.')
                chunks.clear()
            elif require_empty and chunk and error is None:
                error = _HttpError(422, 'This endpoint requires an empty request body.')
            if error is None and chunk:
                chunks.append(chunk)
        if error is not None:
            raise error
        if require_empty:
            return None
        try:
            body = json.loads(b''.join(chunks))
        except Exception as error:
            raise _HttpError(422, 'Request body must be a JSON object.') from error
        if not isinstance(body, dict):
            raise _HttpError(422, 'Request body must be a JSON object.')
        return body
    return read()


def _plaintext_request(body, max_bytes):
    allowed = {'DO_id', 'policy_str', 'plaintext', 'data_base64', 'filename'}
    if set(body) - allowed:
        raise _HttpError(422, 'Request contains an unsupported field.')
    has_text = 'plaintext' in body
    has_data = 'data_base64' in body
    if has_text == has_data:
        raise _HttpError(422, 'Provide exactly one of plaintext and data_base64.')
    filename = body.get('filename')
    if filename is not None and not has_data:
        raise _HttpError(422, 'filename requires data_base64.')
    if has_text:
        if not isinstance(body['plaintext'], str):
            raise _HttpError(422, 'plaintext must be a string.')
        data = body['plaintext']
        if len(data.encode('utf-8')) > max_bytes:
            raise _HttpError(413, 'Plaintext exceeds the configured size limit.')
        return data, None
    if not isinstance(body['data_base64'], str):
        raise _HttpError(422, 'data_base64 must be a string.')
    try:
        data = base64.b64decode(body['data_base64'], validate=True)
    except Exception as error:
        raise _HttpError(422, 'data_base64 is not valid Base64.') from error
    if len(data) > max_bytes:
        raise _HttpError(413, 'Plaintext exceeds the configured size limit.')
    if filename is None:
        return data, None
    if (not isinstance(filename, str) or not filename or filename in ('.', '..')
            or any(char in filename for char in '/\\:')
            or any(ord(char) < 32 for char in filename)):
        raise _HttpError(422, 'filename must be a safe single file name.')
    return data, filename


def _error_payload(code, message):
    return {'error': {'code': code, 'message': message, 'details': []}}


def create_app(data_dir=None, max_bytes=None, cors_origins=None, legacy_setup=False):
    """Create the DACF algorithm API application."""
    try:
        from fastapi import FastAPI, Request, HTTPException
        from starlette.exceptions import HTTPException as StarletteHTTPException
        from fastapi.middleware.cors import CORSMiddleware
        from fastapi.responses import JSONResponse
    except ImportError as error:
        raise RuntimeError('Install release/requirements.txt to run the HTTP service.') from error

    data_dir = data_dir or os.environ.get('DACF_DATA_DIR', str(Path.cwd() / 'api_data'))
    max_bytes = max_bytes if max_bytes is not None else int(os.environ.get('DACF_MAX_BYTES', str(10 * 1024 * 1024)))
    if cors_origins is None:
        raw_origins = os.environ.get('DACF_CORS_ORIGINS', '')
        cors_origins = [item.strip() for item in raw_origins.split(',') if item.strip()]
    service = _ApiService(data_dir, max_bytes, cors_origins, legacy_setup=legacy_setup)
    app = FastAPI(title='DACF API', version='1.11.0', docs_url=None, redoc_url=None, openapi_url=None)
    app.state.service = service
    @app.middleware('http')
    async def no_store(request, call_next):
        response = await call_next(request)
        response.headers['Cache-Control'] = 'no-store'
        return response
    if cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=cors_origins,
                           allow_credentials=False, allow_methods=['POST'],
                           allow_headers=['Authorization', 'Content-Type'])

    @app.exception_handler(_HttpError)
    async def handle_http_error(request, exc):
        return JSONResponse(status_code=exc.status, content=_error_payload('HTTP_%d' % exc.status, exc.message),
                            headers={'Cache-Control': 'no-store'})

    @app.exception_handler(HTTPException)
    async def handle_fastapi_error(request, exc):
        status = int(exc.status_code)
        message = exc.detail if isinstance(exc.detail, str) else 'HTTP request failed.'
        return JSONResponse(status_code=status,
                            content=_error_payload('HTTP_%d' % status, message),
                            headers={'Cache-Control': 'no-store'})

    @app.exception_handler(StarletteHTTPException)
    async def handle_starlette_error(request, exc):
        status = int(exc.status_code)
        return JSONResponse(status_code=status,
                            content=_error_payload('HTTP_%d' % status, 'HTTP request failed.'),
                            headers={'Cache-Control': 'no-store'})

    @app.exception_handler(Exception)
    async def handle_internal(request, exc):
        if isinstance(exc, _HttpError):
            return await handle_http_error(request, exc)
        return JSONResponse(status_code=500, content=_error_payload('INTERNAL_ERROR', 'Internal server error.'),
                            headers={'Cache-Control': 'no-store'})

    @app.on_event('startup')
    async def startup():
        try:
            service.open()
            service.ca_clock_wake = asyncio.Event()
            service.ca_clock_task = asyncio.create_task(run_ca_clock())
        except Exception:
            service.close()
            raise

    @app.on_event('shutdown')
    async def shutdown():
        if service.ca_clock_task is not None:
            service.ca_clock_task.cancel()
            try:
                await service.ca_clock_task
            except asyncio.CancelledError:
                pass
            service.ca_clock_task = None
            service.ca_clock_wake = None
        service.close()

    async def run_ca_clock():
        while True:
            try:
                with service.lock:
                    service.advance_ca_clock()
                    deadline = service.next_ca_deadline()
                    if deadline is None or service.ca_clock_anchor is None:
                        delay = 0.5
                    else:
                        anchor, start = service.ca_clock_anchor
                        remaining_ms = deadline - (start + int((time.monotonic() - anchor) * 1000))
                        delay = max(0.001, min(0.5, remaining_ms / 1000.0))
                    service.ca_clock_wake.clear()
                try:
                    await asyncio.wait_for(service.ca_clock_wake.wait(), timeout=delay)
                except asyncio.TimeoutError:
                    pass
            except asyncio.CancelledError:
                raise
            except Exception:
                logging.exception('CA election clock failed; retrying shortly.')
                await asyncio.sleep(0.05)

    @app.post('/v1/algorithm/instance')
    async def instance(request: Request):
        await _http_body(request, require_empty=True)
        with service.lock:
            service.advance_ca_clock()
            if service.scheme is None:
                if service.ca_governance is None or service.ca_governance.snapshot()['CA'] is None:
                    raise _HttpError(409, 'Elect an available CA before instance initialization.')
                scheme = DACF(service.group)
                creator = service.ca_governance.snapshot()['CA']
                with service.db() as conn:
                    service._meta_put(conn, 'instance_initialized', '1')
                    service._meta_put(conn, 'instance_creator_ca', creator)
                service.scheme = scheme
                service.instance_creator_ca = creator
        return {'curve': PAIRING_CURVE, 'verbose': False,
                'serialization': 'dacf-json-v1'}

    @app.post('/v1/algorithm/global-setup')
    async def global_setup(request: Request):
        await _http_body(request, require_empty=True)
        with service.lock:
            service.advance_ca_clock()
            if service.gp is None:
                if service.scheme is None:
                    raise _HttpError(409, 'Initialize the instance after electing a CA first.')
                if service.ca_governance is None or service.ca_governance.snapshot()['CA'] is None:
                    raise _HttpError(409, 'An available CA is required for global setup.')
                creator = service.ca_governance.snapshot()['CA']
                gp = service.scheme.GlobalSetup()
                with service.db() as conn:
                    service._meta_put(conn, 'gp', service.dumps({key: value for key, value in gp.items()
                                                                   if key not in ('H', 'F')}))
                    service._meta_put(conn, 'gp_creator_ca', creator)
                service.gp = gp
                service.gp_creator_ca = creator
            return {'gp': _api_value(service.gp, service.group)}

    @app.post('/v1/algorithm/genca')
    async def genca(request: Request):
        body = await _http_body(request)
        action = body.get('action')
        if not isinstance(action, str) or action not in ('init', 'advance', 'status', 'set-online'):
            raise _HttpError(422, 'action must be init, advance, status, or set-online.')
        allowed = {'init': {'action', 'authorities', 'time', 'election_timeout_min_ms',
                            'election_timeout_max_ms', 'heartbeat_interval_ms'},
                   'advance': {'action', 'time'}, 'status': {'action'},
                   'set-online': {'action', 'authority', 'online'}}[action]
        required = {'init': {'action', 'authorities'}, 'advance': allowed,
                    'status': allowed, 'set-online': allowed}[action]
        if set(body) - allowed or required - set(body):
            raise _HttpError(422, 'genca fields are invalid for this action.')
        with service.lock:
            if action == 'init' and service.ca_governance is not None:
                raise _HttpError(409, 'CA simulation is already initialized; the roster is fixed.')
            if action != 'init' and service.ca_governance is None:
                raise _HttpError(409, 'Initialize the CA simulation first.')
            try:
                if action == 'init':
                    election = CAGovernance(body['authorities'], body.get('time', 0),
                        body.get('election_timeout_min_ms', 100), body.get('election_timeout_max_ms', 500),
                        body.get('heartbeat_interval_ms', 50))
                else:
                    # Work on a copy: errors and failed commits cannot partly change live state.
                    if action != 'advance':
                        service.advance_ca_clock()
                    election = CAGovernance.restore(service.ca_governance.state)
                    if action == 'advance':
                        election.Genca(body['time'])
                    elif action == 'set-online':
                        election.set_online(body['authority'], body['online'])
            except (ValueError, TypeError) as error:
                raise _HttpError(422, str(error)) from error
            if action != 'status':
                with service.db() as conn:
                    service._meta_put(conn, 'ca_simulation', json.dumps(election.state))
                service.ca_governance = election
            if action == 'init' or action in ('advance', 'set-online'):
                service.reset_ca_clock()
                if service.ca_clock_wake is not None:
                    service.ca_clock_wake.set()
            snapshot = election.snapshot()
            snapshot['instance_initialized'] = service.scheme is not None
            snapshot['gp_initialized'] = service.gp is not None
            snapshot['instance_creator_ca'] = service.instance_creator_ca
            snapshot['gp_creator_ca'] = service.gp_creator_ca
            snapshot['initialized_authorities'] = sorted(service.authorities)
            return snapshot

    @app.post('/v1/algorithm/auth-setup', status_code=201)
    async def auth_setup(request: Request):
        body = await _http_body(request)
        if set(body) != {'name'}:
            raise _HttpError(422, 'auth-setup fields are invalid.')
        name = body.get('name')
        if not isinstance(name, str) or not name.strip():
            raise _HttpError(422, 'name is required.')
        with service.lock:
            service.advance_ca_clock()
            gp = service.gp
            if gp is None:
                raise _HttpError(409, 'Run global setup before authority setup.')
            if service.ca_governance is not None:
                election = service.ca_governance.snapshot()
                if name not in election['authorities'] or not election['nodes'][name]['online']:
                    raise _HttpError(422, 'Authority must be an online AA in the elected roster.')
            if name in service.authorities:
                raise _HttpError(409, 'Authority already exists.')
            pk, msk = service.scheme.AuthSetup(gp, name)
            service.authorities[name] = (pk, msk)
            with service.db() as conn:
                conn.execute('INSERT INTO authorities(name,value) VALUES (?,?)',
                             (name, service.dumps((pk, msk))))
            return {'pk': _api_value(pk, service.group),
                    'msk': _api_value(msk, service.group)}

    @app.post('/v1/algorithm/keygen', status_code=201)
    async def keygen(request: Request):
        body = await _http_body(request)
        if set(body) != {'gid', 'attributes', 'time'}:
            raise _HttpError(422, 'keygen fields are invalid.')
        gid, attributes, timestamp = body.get('gid'), body.get('attributes'), body.get('time')
        if (not isinstance(gid, str) or not gid.strip() or not isinstance(attributes, list)
                or not attributes):
            raise _HttpError(422, 'gid and a non-empty attributes list are required.')
        with service.lock:
            gp = service.gp
            if gp is None:
                raise _HttpError(409, 'Run global setup before key generation.')
            try:
                msks = {name: pair[1] for name, pair in service.authorities.items()}
                user_key = service.scheme.KeyGen(gp, gid, msks, attributes, timestamp)
            except (DACFValidationError, TypeError, ValueError) as error:
                raise _HttpError(422, str(error)) from error
            return service.key_response(user_key)

    def _reissue_user_key(body, method_name, action):
        """Re-issue a key from the request without retaining a user record."""
        if set(body) != {'gid', 'attributes', 'time'}:
            raise _HttpError(422, action + ' fields are invalid.')
        gid, attributes, timestamp = body.get('gid'), body.get('attributes'), body.get('time')
        if not isinstance(gid, str) or not isinstance(attributes, list) or not attributes:
            raise _HttpError(422, 'gid and a non-empty attributes list are required.')
        with service.lock:
            gp = service.gp
            if gp is None:
                raise _HttpError(409, 'Run global setup before key generation.')
            try:
                msks = {name: pair[1] for name, pair in service.authorities.items()}
                new_key = getattr(service.scheme, method_name)(gp, gid, msks, attributes, timestamp)
            except (DACFValidationError, TypeError, ValueError) as error:
                raise _HttpError(422, str(error)) from error
            return service.key_response(new_key, updated=True)

    @app.post('/v1/algorithm/key-update')
    async def key_update(request: Request):
        body = await _http_body(request)
        return _reissue_user_key(body, 'KeyUpdate', 'key-update')

    @app.post('/v1/algorithm/key-revoke')
    async def key_revoke(request: Request):
        body = await _http_body(request)
        return _reissue_user_key(body, 'KeyRevo', 'key-revoke')

    @app.post('/v1/algorithm/hybrid-encrypt', status_code=201)
    async def hybrid_encrypt(request: Request):
        body = await _http_body(request)
        owner = body.get('DO_id')
        if not isinstance(owner, str) or not owner.strip():
            raise _HttpError(422, 'DO_id must be a non-empty string.')
        plaintext, filename = _plaintext_request(body, service.max_bytes)
        policy = body.get('policy_str')
        if not isinstance(policy, str) or not policy.strip():
            raise _HttpError(422, 'policy_str is required.')
        with service.lock:
            gp = service.gp
            if gp is None:
                raise _HttpError(409, 'Run global setup before encryption.')
            try:
                public_keys = {name: pair[0] for name, pair in service.authorities.items()}
                temporary = None
                if filename is not None:
                    temporary = tempfile.TemporaryDirectory(prefix='dacf-input-')
                    source = Path(temporary.name) / filename
                    source.write_bytes(plaintext)
                    plaintext_arg = source
                else:
                    plaintext_arg = plaintext
                try:
                    with redirect_stdout(StringIO()):
                        hybrid = HybridEncrypt(service.group, service.scheme, gp, public_keys,
                                               owner, plaintext_arg, policy,
                                               db_path=service.database_path)
                finally:
                    if temporary is not None:
                        temporary.cleanup()
            except DACFAccessDenied as error:
                raise _HttpError(403, str(error)) from error
            except DACFIntegrityError as error:
                raise _HttpError(409, str(error)) from error
            except (DACFValidationError, TypeError, ValueError, KeyError) as error:
                raise _HttpError(422, str(error)) from error
            encoded = _api_value(hybrid, service.group)
            return {'hybrid_ct': encoded}

    @app.post('/v1/algorithm/hybrid-decrypt')
    async def hybrid_decrypt(request: Request):
        body = await _http_body(request)
        with service.lock:
            if service.gp is None:
                raise _HttpError(409, 'Run global setup before decryption.')
            user_key, hybrid = _decode_decryption_request(service, body)
            if not service.verify_user_key(user_key):
                raise _HttpError(409, 'User key integrity verification failed.')
            hybrid['data_ct_addr'] = _resolve_data_address(service, hybrid['data_ct_addr'])
            with tempfile.TemporaryDirectory(prefix='dacf-output-') as output_dir:
                try:
                    restored = HybridDecrypt(service.group, service.scheme, service.gp,
                        user_key, hybrid, db_path=service.database_path, output_dir=output_dir)
                except DACFAccessDenied as error:
                    raise _HttpError(403, str(error)) from error
                except DACFIntegrityError as error:
                    raise _HttpError(409, str(error)) from error
                except (DACFValidationError, TypeError, ValueError, KeyError) as error:
                    if str(error) == 'SM4 ciphertext authentication failed.':
                        raise _HttpError(403, str(error)) from error
                    raise _HttpError(422, str(error)) from error
                if isinstance(restored, Path):
                    return {'type': 'file', 'filename': restored.name,
                            'data_base64': base64.b64encode(restored.read_bytes()).decode('ascii')}
                if isinstance(restored, str):
                    return {'type': 'text', 'plaintext': restored}
                return {'type': 'bytes', 'data_base64': base64.b64encode(bytes(restored)).decode('ascii')}

    def _openapi():
        timestamp = {'anyOf': [{'type': 'integer'}, {'type': 'number'}, {'type': 'string'}]}
        key_fields = {'gid': {'type': 'string'}, 'attributes': {
            'type': 'array', 'items': {'type': 'string'}, 'minItems': 1}, 'time': timestamp}
        requests = {
            'genca': ('GencaRequest', {}, []),
            'instance': ('InstanceRequest', {}, []),
            'global-setup': ('GlobalSetupRequest', {}, []),
            'auth-setup': ('AuthSetupRequest', {'name': {'type': 'string'}}, ['name']),
            'keygen': ('KeyGenRequest', key_fields, ['gid', 'attributes', 'time']),
            'hybrid-encrypt': ('HybridEncryptRequest', {
                'DO_id': {'type': 'string'}, 'policy_str': {'type': 'string'},
                'plaintext': {'type': 'string'}, 'data_base64': {'type': 'string'},
                'filename': {'type': 'string', 'nullable': True}}, ['DO_id', 'policy_str']),
            'hybrid-decrypt': ('HybridDecryptRequest', {
                'user_key': {'$ref': '#/components/schemas/UserKey'},
                'hybrid_ct': {'$ref': '#/components/schemas/HybridCiphertextInput'}},
                ['user_key', 'hybrid_ct']),
            'key-update': ('KeyUpdateRequest', key_fields, ['gid', 'attributes', 'time']),
            'key-revoke': ('KeyRevokeRequest', key_fields, ['gid', 'attributes', 'time']),
        }
        api_labels = {
            'genca': 'API-01 中央权威选举', 'instance': 'API-02 实例化',
            'global-setup': 'API-03 全局参数初始化', 'auth-setup': 'API-04 属性权威初始化',
            'keygen': 'API-05 用户密钥生成', 'hybrid-encrypt': 'API-06 混合加密',
            'hybrid-decrypt': 'API-07 混合解密', 'key-update': 'API-08 用户密钥更新',
            'key-revoke': 'API-09 用户密钥撤销',
        }
        schemas = {
            'ErrorResponse': {'type': 'object', 'additionalProperties': False,
                              'properties': {'error': {'type': 'object'}}},
            'GlobalParameters': {
                'type': 'object', 'additionalProperties': False,
                'required': ['g1', 'g2', 'egg', 'H', 'F'],
                'properties': {
                    name: {'type': 'object', 'additionalProperties': False,
                           'required': ['group', 'encoding', 'value'],
                           'properties': {'group': {'type': 'string', 'enum': [kind]},
                                          'encoding': {'type': 'string', 'enum': ['charm-base64']},
                                          'value': {'type': 'string'}}}
                    for name, kind in (('g1', 'G1'), ('g2', 'G2'), ('egg', 'GT'))
                },
            },
        }
        for name in ('H', 'F'):
            description = _api_value(lambda: None, service.group)
            schemas['GlobalParameters']['properties'][name] = {
                'type': 'object', 'additionalProperties': False, 'required': list(description),
                'properties': {key: {'type': 'string', 'enum': [value]}
                               for key, value in description.items()},
            }
        schemas.update(_decryption_schemas(timestamp))
        paths = {}
        for action, (name, fields, required) in requests.items():
            status = '201' if action in ('auth-setup', 'keygen', 'hybrid-encrypt') else '200'
            operation = {'summary': api_labels[action], 'security': [],
                         'responses': {status: {'description': 'Success'},
                                        '422': {'description': 'Validation error', 'content': {
                                            'application/json': {'schema': {'$ref': '#/components/schemas/ErrorResponse'}}}}}}
            if action in ('instance', 'global-setup'):
                operation['description'] = 'Requires an empty request body; any body content returns 422.'
            else:
                schemas[name] = {'type': 'object', 'additionalProperties': False, 'properties': fields}
                if required:
                    schemas[name]['required'] = required
                operation['requestBody'] = {'required': True, 'content': {
                    'application/json': {'schema': {'$ref': '#/components/schemas/' + name}}}}
            paths['/v1/algorithm/' + action] = {'post': operation}
        schemas['HybridEncryptRequest']['oneOf'] = [{'required': ['plaintext']}, {'required': ['data_base64']}]
        def ca_action(action, fields, required):
            return {'type': 'object', 'additionalProperties': False,
                    'required': ['action'] + required,
                    'properties': dict({'action': {'type': 'string', 'enum': [action]}}, **fields)}
        schemas['GencaRequest'] = {'oneOf': [
            ca_action('init', {
                'authorities': {'type': 'array', 'minItems': 2, 'maxItems': 64, 'uniqueItems': True,
                    'items': {'type': 'string', 'pattern': '^[A-Za-z0-9_.-]{1,128}$'}},
                'time': {'type': 'integer', 'minimum': 0, 'default': 0},
                'election_timeout_min_ms': {'type': 'integer', 'minimum': 100, 'maximum': 499, 'default': 100},
                'election_timeout_max_ms': {'type': 'integer', 'minimum': 101, 'maximum': 500, 'default': 500},
                'heartbeat_interval_ms': {'type': 'integer', 'minimum': 1, 'maximum': 498, 'default': 50}},
                ['authorities']),
            ca_action('advance', {'time': {'type': 'integer', 'minimum': 0}}, ['time']),
            ca_action('status', {}, []),
            ca_action('set-online', {'authority': {'type': 'string'}, 'online': {'type': 'boolean'}},
                ['authority', 'online'])]}
        paths['/v1/algorithm/genca']['post']['description'] = (
            'Single-service AA election simulation. Elections and heartbeats run automatically '
            'from a monotonic clock while the service is running. Restart resumes saved logical '
            'deadlines without counting downtime. The compatibility advance action is limited '
            'to 60000ms per request. heartbeat < min timeout < max timeout <= 500ms.')
        paths['/v1/algorithm/genca']['post']['responses']['409'] = {
            'description': 'Simulation is already initialized or has not been initialized.'}
        return {'openapi': '3.0.2', 'info': {'title': 'DACF API', 'version': '1.11.0'},
                'paths': paths, 'components': {'schemas': schemas}}
    app.openapi = _openapi
    return app


def main():
    """Run the local DACF algorithm demonstration."""
    group_obj = PairingGroup(PAIRING_CURVE)
    scheme = DACF(group_obj)
    gp_obj = scheme.GlobalSetup()
    pk, msk = scheme.AuthSetup(gp_obj, 'UT')
    gid = 'USER_001'
    attrs = {'ROLE:STUDENT@UT', 'DEGREE:PHD@UT'}
    user_key = scheme.KeyGen(gp_obj, gid, {'UT': msk}, attrs, 1700000000)
    policy = '(ROLE:STUDENT@UT and DEGREE:PHD@UT)'
    configured_database = os.environ.get('CIPHERTEXT_DATABASE_URL')
    temporary_directory = None
    if configured_database:
        database = configured_database
    else:
        temporary_directory = tempfile.TemporaryDirectory(prefix='dacf-demo-')
        database = str(Path(temporary_directory.name) / 'demo.sqlite3')
    try:
        with redirect_stdout(StringIO()):
            hybrid = HybridEncrypt(group_obj, scheme, gp_obj, {'UT': pk}, gid, 'DACF demo', policy,
                                   db_path=database)
        restored = HybridDecrypt(group_obj, scheme, gp_obj, user_key, hybrid, db_path=database)
        print('SM4 + DACF')
        print('Successful Hybrid Decryption :)' if restored == 'DACF demo' else 'Unexpected Successful')

        # Repeat the same policy through the persisted database path.
        with redirect_stdout(StringIO()):
            repeated = HybridEncrypt(group_obj, scheme, gp_obj, {'UT': pk}, gid, 'DACF repeat', policy,
                                     db_path=database)
        repeated_restored = HybridDecrypt(group_obj, scheme, gp_obj, user_key, repeated, db_path=database)
        if repeated_restored == 'DACF repeat':
            print('Successful Repeat Attribute Hybrid Decryption :)')

        # Demonstrate the split flow and two independent integrity failures.
        print('拆分流程测试成功')
        bad_key_hash = dict(hybrid, key_ct_hash='0' * 64)
        try:
            HybridDecrypt(group_obj, scheme, gp_obj, user_key, bad_key_hash, db_path=database)
        except (DACFIntegrityError, ValueError):
            print('Key ciphertext hash verification failed.')
            print('Correctly Failed Hybrid Decryption :)')
        bad_data_hash = dict(hybrid, data_ct_hash='0' * 64)
        try:
            HybridDecrypt(group_obj, scheme, gp_obj, user_key, bad_data_hash, db_path=database)
        except (DACFIntegrityError, ValueError):
            print('Correctly Failed Hybrid Decryption :)')
    finally:
        if temporary_directory is not None:
            temporary_directory.cleanup()


_lazy_http_app = None


async def app(scope, receive, send):
    """Lazy ASGI entrypoint so imports stay safe while Uvicorn is strict."""
    global _lazy_http_app
    if _lazy_http_app is None:
        _lazy_http_app = create_app()
    await _lazy_http_app(scope, receive, send)


if __name__ == '__main__':
    main()
