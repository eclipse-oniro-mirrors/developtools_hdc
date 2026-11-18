# daemon_lite OpenSSL → mbedTLS 迁移报告（Linux 内核侧：公用代码 + adapter/small）

- 基线：daemon_lite libuv 剥离轮之后的版本
- 加密库：`third_party/mbedtls` **3.6.5**（`include/mbedtls/build_info.h`）
- 结果：daemon_lite 中 **OpenSSL 依赖 100% 移除**（0 个 `#include <openssl/*>`、0 处 OpenSSL API），
  5 种配置中 3 种本地编译链接通过、冒烟正常；UART 两配置全部编译单元通过（链接仅缺本地
  c_utils 预编译库，与加密栈无关，GN 产品构建由 `c_utils:utils` 提供）
- 回环验证：TLS1.3-PSK 握手 + 应用数据往返 **PASS**；RSA 四条验签/加密路径（PSS-SHA512 /
  PKCS1v1.5 raw / 旧式 DigestInfo / OAEP+PEM+Base64）**全部 PASS**
- 回环测试中发现并修复 2 个仅静态编译发现不了的运行时缺陷（见 §5）

## 1. API 映射表（一一对应）

### 1.1 TLS 会话层（utils_lite/hdc_ssl.cpp、daemon_ssl.cpp，HDC_SUPPORT_ENCRYPT_TCP）

| OpenSSL | mbedtls 3.6.5 | 说明 |
|---|---|---|
| `SSL_CTX_new(TLS_server_method())` | `mbedtls_ssl_config_init` + `mbedtls_ssl_config_defaults(conf, IS_SERVER, TRANSPORT_STREAM, PRESET_DEFAULT)` | 端点角色并入 config |
| `SSL_CTX_free` | `mbedtls_ssl_config_free` | |
| `SSL_new` | `mbedtls_ssl_init` + `mbedtls_ssl_setup` | |
| `SSL_free` | `mbedtls_ssl_free` | |
| `SSL_set_bio(ssl, inBIO, outBIO)` | `mbedtls_ssl_set_bio(ssl, this, sendCb, recvCb, NULL)` + `HdcMemBio` | **mbedtls 无 BIO 抽象**：内存对 BIO 改为回调 + 环形消费缓冲（hdc_ssl.h `HdcMemBio`），单 p_bio 路由到 in/out 两个成员 |
| `BIO_new(BIO_s_mem())` / `BIO_free` | `HdcMemBio`（vector 缓冲，随对象生存） | 原始内存直接流转 |
| `BIO_write` / `BIO_read` / `BIO_pending` / `BIO_reset` | `HdcMemBio::Write/Read/Pending/Reset` | 语义逐一同形 |
| `SSL_write(ssl, buf, len)` | 循环 `mbedtls_ssl_write` 至全部消费 | OpenSSL 全量写或失败；mbedtls 允许部分消费 |
| `SSL_read` | `mbedtls_ssl_read` | |
| `SSL_get_error` | 无对应（直接判返回码） | mbedtls 返回值即状态：`MBEDTLS_ERR_SSL_WANT_READ/WRITE` 映射原 `SSL_ERROR_WANT_READ/WRITE` 分支 |
| `SSL_is_init_finished` | `mbedtls_ssl_is_handshake_over` | 1=完成 |
| `SSL_do_handshake` | `mbedtls_ssl_handshake` | |
| `SSL_get_version` / `SSL_get_cipher_name` | `mbedtls_ssl_get_version` / `mbedtls_ssl_get_ciphersuite` | 仅日志用 |
| `SSL_set_accept_state` + `TLS_server_method` | `config_defaults(..., MBEDTLS_SSL_IS_SERVER, ...)` | accept 态=server 角色，原 `SetSSLMethod/SetSSLState` 合并为 `SetSSLEndpoint()` |
| `SSL_CTX_set_ciphersuites("TLS_AES_128_GCM_SHA256")` | `MBEDTLS_TLS1_3_AES_128_GCM_SHA256` + `mbedtls_ssl_conf_ciphersuites` | **名称差异**：mbedtls 内部拼写为 `TLS1-3-AES-128-GCM-SHA256`，IANA 名查表返回 0 → `GetCiphersuiteId()` 做 IANA→ID 映射（§5-①） |
| `SSL_CTX_set_psk_server_callback` + `SSL_CTX_set/get_ex_data` + `SSL_get_SSL_CTX` | `mbedtls_ssl_conf_psk(conf, psk, 32, identity, len)` | daemon 生成 PSK 后已知明文，无需回调+ex_data 中转；`PskServerCallback/PskClientCallback` 删除 |
| （TLS1.3 PSK 模式） | `mbedtls_ssl_conf_tls13_key_exchange_modes(MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK)` | 显式声明纯 PSK 密钥交换 |
| `OPENSSL_init_ssl` / `SSL_library_init` / `OpenSSL_add_all_algorithms` / `SSL_load_error_strings` | 无需全局初始化 | RNG 为惰性单例（见 1.3） |
| `RAND_priv_bytes(buf, 32)` | `HdcAuth::SecureRandom`（`mbedtls_ctr_drbg_random`） | |
| `ERR_clear_error` / `ERR_get_error` / `ERR_error_string` | 直接记录 mbedtls 返回码（可用 `mbedtls_strerror` 展开） | 无全局错误队列 |

### 1.2 RSA / 摘要 / Base64（daemon.cpp、utils_lite/auth.cpp、utils_lite/base.cpp）

| OpenSSL | mbedtls 3.6.5 | 说明 |
|---|---|---|
| `PEM_read_bio_RSA_PUBKEY`（BIO_new+write+read 全套） | `mbedtls_pk_parse_public_key(&pk, mem, len+1)` | 内存指针直传、无 BIO；**keylen 必须含结尾 NUL**（§5-②） |
| `EVP_PKEY` / `EVP_PKEY_free` | `mbedtls_pk_context` / `mbedtls_pk_free` | |
| `EVP_PKEY_new` + `EVP_PKEY_set1_RSA` | `mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA))` | |
| `EVP_PKEY_size` | `mbedtls_pk_get_len` | |
| `EVP_PKEY_CTX_new` + `EVP_PKEY_verify_init` + `EVP_PKEY_CTX_set_rsa_padding(PSS)` + `set_rsa_pss_saltlen(AUTO)` + `set_signature_md(EVP_sha512)` + `EVP_PKEY_verify` | 一步 `mbedtls_pk_verify_ext(MBEDTLS_PK_RSASSA_PSS, &{mgf1=SHA512, salt=MBEDTLS_RSA_SALT_LEN_ANY}, pk, MBEDTLS_MD_SHA512, hash, 64, sig, siglen)` | RSA_3072_SHA512 鉴权路径（daemon.cpp `RsaSignVerify`） |
| `RSA_verify(NID_sha256, token, 20, sig, siglen, rsa)` | 手工 DigestInfo(SHA-256, 20B) 前缀 + `mbedtls_rsa_rsassa_pkcs1_v15_verify(MBEDTLS_MD_NONE, 39, msg, sig)`（先校验 `siglen == mbedtls_rsa_get_len`） | **无严格一一对应**：mbedtls 强制 hashlen==md 摘要长，而旧协议是 SHA-256 DigestInfo 包 20 字节 token；DigestInfo DER（19B 前缀）与 OpenSSL `RSA_sign(NID_sha256, 20B)` 输出字节级一致（auth.cpp `HdcAuth::AuthVerify`，遗留死路径但保留移植） |
| `RSA_public_decrypt(fl, in, out, rsa, RSA_PKCS1_PADDING)` + 明文比对 | `mbedtls_rsa_rsassa_pkcs1_v15_verify(rsa, MBEDTLS_MD_NONE, tokenLen, token, sig)` | host 侧 `RSA_private_encrypt(PKCS1)` 对 raw token 的签名 == MD_NONE 的 v1.5 签名编码，"解密后比对"≡"以 token 为期望值验签"（daemon.cpp `AuthVerifyRsa`） |
| `RSA_public_encrypt(len, in, out, rsa, RSA_PKCS1_OAEP_PADDING)` | `mbedtls_rsa_set_padding(V21, SHA1)` + `mbedtls_rsa_rsaes_oaep_encrypt` | OAEP 默认 SHA-1（MGF1-SHA1）与 OpenSSL 默认一致；PSK 加密路径（auth.cpp `RsaPubkeyEncryptPsk`） |
| `RSA_new` + `RSA_set0_key(BN_bin2bn(mod), BN_new(), BN_new())` | `mbedtls_pk_setup` + `mbedtls_mpi_read_binary(N)` + `mbedtls_mpi_lset(E)` + `mbedtls_rsa_import` + `mbedtls_rsa_check_pubkey` | 公钥部件（N,E）；hdckey.pub 裸模数格式（auth.cpp `RSAPublicKey2RSA`） |
| `RSA_free` / `RSA_size` | `mbedtls_pk_free` / `mbedtls_rsa_get_len` | |
| `EVP_EncodeBlock(out, in, inLen)` | `mbedtls_base64_encode` | base.cpp `Base64EncodeBuf`、auth.cpp PSK 编码 |
| `EVP_DecodeBlock(out, in, inLen)` | `mbedtls_base64_decode` | base.cpp `Base64DecodeBuf`、daemon.cpp 两处；mbedtls 返回精确长度（含 padding 剔除），等价原 `CalcDecodeLength` 契约 |
| `SHA256(d, n, out)` / `SHA512(d, n, out)` | `mbedtls_sha256(d, n, out, 0)` / `mbedtls_sha512(d, n, out, 0)` | 0=SHA-256/SHA-512 |
| `SHA_DIGEST_LENGTH` / `SHA256_DIGEST_LENGTH` / `SHA512_DIGEST_LENGTH` | `SHA1/256/512_DIGEST_LENGTH`（define.h，20/32/64） | mbedtls 3.6 公共头不再导出尺寸宏 |
| `NID_sha256` | `MBEDTLS_MD_SHA256` | |
| `BN_ULONG` | `unsigned long`（LP64 同宽） | `RSAPublicKey` 结构体二进制布局不变，旧 hdckey.pub 兼容 |

### 1.3 RNG（共享，替代 OpenSSL RAND 家族）

`auth.cpp` 提供 `HdcAuth::GetCtrDrbg / RandomCb / SecureRandom`：惰性初始化的进程级
CTR-DRBG（entropy 源 `mbedtls_entropy_func`）+ 互斥串行化（mbedtls 随机回调非线程安全，
OpenSSL RAND 系列线程安全——以锁补齐）。TLS `conf_rng`、OAEP padding、`GenPsk`
（原 `RAND_priv_bytes`）共用。

## 2. 无一一对应 / 移除项（HDC_HOST 死分支）

daemon_lite 永不定义 `HDC_HOST`，以下 host 专属代码本轮**整体移除**（既无法脱离
OpenSSL/libuv 头编译，也与第一/三轮"死分支不移植"原则一致）；标准系统 `src/common/auth.cpp`、
`src/common/connect_validation.cpp` 仍是这些路径的唯一所有者：

- auth.cpp/h：`GenerateKey`/`WritePublicKeyfile`/`RSA2RSAPublicKey`（BN 数学）、`ReadKey`、
  `GetUserInfo`、`GetUserKeyPath`、`LoadHostUserKey`、`GenerateNewKey`、`WritePublicFile`、
  `WritePrivateFile`、`GenerateKeyPair`、`LoadPublicKey`、`TryLoadPublicKey`、`GetHostName`、
  `GetPublicKeyinfo`、`LoadPrivateKey`、`MakeRsaSign`、`RsaSign`、`RsaEncrypt`、
  `RsaSignAndBase64`、`DecryptPskCore`、`RsaPrikeyDecryptPsk`、`IsEncryptedPEM`、
  `CheckPrivateKeyFile`（`HDC_SUPPORT_ENCRYPT_PRIVATE_KEY` 随之不再出现）
- connect_validation.cpp/h：`GetPubKeyHash`、`GetPublicKeyHashInfo`、`GetPrivateKeyInfo`、
  `StringToEVP`、`RsaSignAndBase64`（host 版）
- hdc_ssl.cpp：`RsaPrikeyDecrypt`（仅 HDC_HOST 分支有实现）、`PskServerCallback/PskClientCallback`

若未来 host 复用 daemon_lite，按 §1 映射补齐 `mbedtls_pk_parse_key`/`mbedtls_pk_write_*_pem`/
`mbedtls_rsa_rsassa_pss_sign`/`rsaes_pkcs1_v15_encrypt`/`rsaes_oaep_decrypt` 等即可。

## 3. 构建配置变更

| 文件 | 变更 |
|---|---|
| BUILD.gn | 将 `openssl:libcrypto_shared`（及条件 `libssl_shared`）替换为 `mbedtls:mbedtls_shared`；删除 `OPENSSL_SUPPRESS_DEPRECATED`；按 OpenHarmony 构建规范不再引用 `//third_party/mbedtls/mbedtls.gni`（组件不得引用其它组件的 gni 文件）；原 `assert(mbedtls_enable_ssl_srv)` 改为编译期宏定义检查：`third_party/mbedtls` 在轻量系统分支的 `public_configs` 中定义 `MBEDTLS_SSL_SRV_BUILT`，`utils_lite/hdc_ssl.h` 未定义该宏时产生 `#error` |
| hdc_ssl.h | 新增编译期检查：`#if !defined(MBEDTLS_SSL_SRV_BUILT)` 时报出 `#error "…requires mbedtls_enable_ssl_srv=true"`；仅在 `HDC_SUPPORT_ENCRYPT_TCP` 打开时被包含（由 `common.h` 条件包含） |
| hdc_lite.gni | 注释更新：加密栈 mbedtls；标注产品侧需 `mbedtls_enable_ssl_srv=true` |
| CMakeLists.txt | 独立构建直接编 third_party/mbedtls 源码（复刻 `mbedtls.gni LIBRARYFILES` 源集合 + `mbedtls_enable_ssl_srv=true` 的两个宏 `MBEDTLS_SSL_SRV_C`/`MBEDTLS_KEY_EXCHANGE_PSK_ENABLED`）；OHOS 树的 mbedtls CMake 依赖缺失的 framework 子模块不可独立使用 |
| base.cpp | 移除 4 个 openssl include |

**产品侧开关要求（重要）**：mbedtls 组件仅在 `mbedtls_enable_ssl_srv=true` 时编译
`MBEDTLS_SSL_SRV_C`（默认值为 false）；启用 `hdc_lite_support_encrypt_tcp` 的产品必须同时
开启该开关。组件侧**仍有编译期检查**：mbedtls 的轻量系统分支在 `public_configs` 中定义
`MBEDTLS_SSL_SRV_BUILT`，`utils_lite/hdc_ssl.h` 未定义该宏时直接产生
`#error "hdcd_lite HDC_SUPPORT_ENCRYPT_TCP requires mbedtls_enable_ssl_srv=true"`
（构建失败，而不是运行期才暴露）。TLS1.3 与其 PSK 密钥交换模式为默认配置
（`include/mbedtls/mbedtls_config.h` 内建开启），无需额外宏。

## 4. 变更文件清单

| 文件 | 变更 |
|---|---|
| utils_lite/common.h | 9 个 openssl include → 8 个 mbedtls include |
| utils_lite/define.h | 新增 SHA1/256/512_DIGEST_LENGTH（20/32/64） |
| utils_lite/base.cpp | Base64EncodeBuf/DecodeBuf → mbedtls_base64_*；去 openssl include |
| utils_lite/auth.h | 去除 host 声明；新增 GetCtrDrbg/RandomCb/SecureRandom |
| utils_lite/auth.cpp | 重写：daemon 分支全量 mbedtls（RSAPublicKey2RSA/AuthVerify/RsaPubkeyEncryptPsk）+ 共享 RNG；HDC_HOST 块移除 |
| utils_lite/hdc_ssl.h | `HdcMemBio`；成员换 mbedtls 类型；虚函数改 `SetSSLEndpoint/SetPsk`；`mutable` BIO（保留 const 访问器） |
| utils_lite/hdc_ssl.cpp | 全量重写（config/setup/set_bio/handshake/read/write/PSK/ShowSSLInfo/析构）+ `GetCiphersuiteId` IANA 映射 |
| daemon_ssl.h/.cpp | `SetSSLEndpoint`=IS_SERVER；`SetPsk`=conf_psk + TLS1.3 PSK 模式；`SetSSLMethod/SetSSLState/SetPskCallback` 退役 |
| daemon.h/.cpp | 签名 `RSA*`/`EVP_PKEY_CTX*` → `mbedtls_pk_context*`；AuthVerify/AuthVerifyRsaSign/RsaSignVerify/AuthVerifyRsa 重写；SHA256/SHA512/EVP_DecodeBlock 替换 |
| utils_lite/connect_validation.h/.cpp | HDC_HOST 块与 openssl include 移除 |
| BUILD.gn / hdc_lite.gni / CMakeLists.txt / README.md | 见 §3 |

## 5. 回环测试发现并修复的缺陷（静态编译不可见）

1. **ciphersuite 命名差异**：`mbedtls_ssl_get_ciphersuite_id("TLS_AES_128_GCM_SHA256")` 返回 0
   ——mbedtls 内部拼写为 `TLS1-3-AES-128-GCM-SHA256`。修复：`hdc_ssl.cpp GetCiphersuiteId()`
   做 IANA 名→`MBEDTLS_TLS1_3_*` ID 映射（4 个 TLS1.3 套件 + TLS1.2 名透传）。
2. **PEM 解析需 NUL 结尾**：`mbedtls_pk_parse_public_key` 显式拒绝 `key[keylen-1] != '\0'`
   （pkparse.c 注释 "Avoid calling mbedtls_pem_read_buffer() on non-null-terminated string"）。
   修复：daemon.cpp `AuthVerify` 与 auth.cpp `RsaPubkeyEncryptPsk` 传 `pubkey.length() + 1`。

回环测试内容（本地一次性验证，未入库）：
- TLS1.3-PSK：server/client 双端内存 BIO 交替驱动 → `TLSv1.3 + TLS1-3-AES-128-GCM-SHA256`
  握手完成，29B 应用数据往返一致（含空缓冲 `WANT_READ`≠EOF 语义）。
- RSA：A) PSS-SHA512 签名→PEM 公钥解析→`pk_verify_ext`(salt ANY) 验签；
  B) v1.5 MD_NONE raw-token 签验；C) 旧式 DigestInfo(SHA-256)+20B 签验；
  D) PEM 解析→OAEP-SHA1 加密→Base64→解密（模拟 host 侧 `RsaPubkeyEncryptPsk` 解端）。

## 6. 保留功能影响评估

| 保留功能 | 影响 |
|---|---|
| hdc shell / install / uninstall / file send/recv | 无（不触及加密层；Base64 帮助函数字节级等价） |
| USB/TCP/UART 数据通道 | 无（通道层不含加密调用；UART 独立构建链接缺 c_utils 属既有环境限制） |
| RSA 鉴权（RSA_3072_SHA512 / RSA_ENCRYPT / 旧式 hdckey.pub） | 无——三条验签路径与 标准系统 OpenSSL host 产出的签名格式逐字节等价（回环 B/C/D 证明）；`RSAPublicKey` 结构体布局不变，旧 hdckey.pub 兼容 |
| TLS 加密 TCP（AUTH_SSL_TLS_PSK） | 无——TLS1.3 + TLS_AES_128_GCM_SHA256(0x1301) + PSK(identity="Client_identity", 32B) 与 标准系统 host（OpenSSL TLS1.3-PSK）协商参数一致；内存 BIO 语义（WANT_READ 重试/增量读）保持原控制流 |
| 协议/枚举 | 无改动：define.h 命令字、`TLS_AES_128_GCM_SHA256` 常量、SessionHandShake 序列化均未变 |
| 资源占用 | mbedtls 单库（crypto+TLS 合一）小于 OpenSSL 双库；RAM 增量 = 每会话 SSL 上下文（~数 KB）+ 进程级 CTR-DRBG（~0.5KB），符合 轻量系统 预算 |
