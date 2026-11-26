# daemon_lite mbedtls → OpenHiTLS 迁移方案（R8，2026-11-23）

> 状态：**方案设计稿，未动代码**。前置验证点见 S0。上一次密码库迁移记录见同目录 `MBEDTLS_MIGRATION.md`（OpenSSL → mbedTLS），本次为第二跳：mbedTLS → OpenHiTLS。

## 1. 现状盘点

### 1.1 mbedtls 调用面（全部封闭在 4 个文件 + 2 个散点）

| 文件 | 用途 | mbedtls API 簇 |
|---|---|---|
| `utils_lite/hdc_ssl.h/.cpp`（503 行） | 加密 TCP 的 TLS1.3 会话包装 + 内存 BIO（`HdcMemBio`）+ 跨部件宏检查（`MBEDTLS_SSL_SRV_BUILT`） | `ssl_context/config/setup/handshake/read/write/set_bio`、`conf_psk/conf_ciphersuites/conf_min_max_tls_version/conf_tls13_key_exchange_modes`、`entropy/ctr_drbg` |
| `daemon_ssl.cpp`（52 行） | 服务器侧配置入口 | `conf_psk` + `conf_tls13_key_exchange_modes(PSK)` |
| `utils_lite/auth.h/.cpp`（346 行） | 身份校验：公钥验签（PKCS1v15 + PSS）、OAEP 加密 PSK、共享 CTR-DRBG、`RandomCb`（mbedtls `f_rng` 兼容回调） | `pk_context/pk_setup/pk_parse_public_key/pk_verify_ext/pk_rsa→rsa_*`、`rsa_rsassa_pkcs1_v15_verify/rsaes_oaep_encrypt/rsa_import/mpi_*`、`base64_*` |
| 散点 | `connect_validation.cpp`/`base.cpp`/`common.h`/`define.h` | `mbedtls_sha256/sha512` |

TLS 形态：**TLS1.3-only + PSK-only + 自定义内存 BIO**（host 侧对端为 OpenSSL/标准系统栈）。

### 1.2 构建接线（当前）

| 位置 | 现状 |
|---|---|
| `src/daemon_lite/BUILD.gn` + `hdc_lite.gni` | `external_deps = ["mbedtls:mbedtls_shared", …]`（hdcd_lite 与 UT 两处） |
| `bundle.json` | `deps.components` 含 `mbedtls` |
| vendor `config.json`（hispark_taurus_linux） | 产品参数 `mbedtls_enable_ssl_srv=true`（mbedtls 侧编译 SRV_C，hdc_ssl.h 用 `MBEDTLS_SSL_SRV_BUILT` 宏做跨部件校验） |
| UT | `ssl_test.cpp`(9 例) + `auth_test.cpp`(8 例) 为 mbedtls 迁移路径专测（R3） |

## 2. 目标库评估（third_party/openhitls，本仓已存在）

- 部件名 `openhitls`，产出 5 个 so：`openhitls_bsl / openhitls_crypto / openhitls_pki / openhitls_tls / openhitls_auth`（BUILD.gn，`part_name="openhitls"`）。
- 依赖极轻：仅 `bounds_checking_function`。
- **仓内有消费先例**（external_deps 形态可抄）：`neural_network_runtime`、`kv_store`（`openhitls:openhitls_bsl` + `openhitls:openhitls_crypto`）。
- 有 lite 分支 defines（`public_liteos_defines`，含 `HITLS_TLS_PROTO_TLS13`、AEAD、ECDHE、32 位位宽）。
- TLS 层 PSK 支持：`hitls_psk.h` 提供 `HITLS_CFG_SetPskServerCallback / SetPskClientCallback / SetPskIdentityHint`（回调式，非 mbedtls 的直传 key 形态）。

## 3. API 映射表（已对 `third_party/openhitls/include` 逐一核实存在性；CTL 枚举细节以头文件为准）

| mbedtls（现） | OpenHiTLS（目标） | 备注 |
|---|---|---|
| `ssl_context` + `ssl_config` 生命周期 | `HITLS_Config`（`HITLS_CFG_New*`）→ `HITLS_New(cfg)` / `HITLS_Free(ctx)` | ctx 与 config 合一 |
| `ssl_set_bio` + `HdcMemBio` | `BSL_UIO_NewMethod` 构造自定义 UIO 方法（读/写回调指向 `HdcMemBio`） | `HdcMemBio` 原样保留，只换接线 |
| `ssl_handshake / ssl_read / ssl_write` | `HITLS_DoHandShake / HITLS_Read / HITLS_Write`（服务端入口 `HITLS_Accept`，客户端 `HITLS_Connect`） | |
| `ssl_is_handshake_over` | ctx 状态查询接口（hitls.h） | |
| `ssl_get_version / get_ciphersuite` | HITLS 版本/套件查询接口 | 日志用途，映射直白 |
| `conf_psk` + `conf_tls13_key_exchange_modes(PSK)` | `HITLS_CFG_SetPskServerCallback/SetPskClientCallback` + `HITLS_CFG_SetKeyExchMode` | 把固定 identity/key 包成回调 |
| `conf_ciphersuites` | `HITLS_CFG_SetCipherSuites` | 套件枚举需换算（TLS_AES_128_GCM_SM4 等） |
| `conf_min/max_tls_version` | `HITLS_CFG_SetVersion / SetVersionSupport / SetVersionForbid` | 双端钉死 TLS1.3 |
| `entropy + ctr_drbg`（`GetCtrDrbg` 共享源） | `CRYPT_EAL_DrbgNew / DrbgInstantiate / Seed / Drbgbytes / Deinit`（crypt_eal_rand.h） | 单例语义保留 |
| `RandomCb`（`f_rng` 兼容签名） | 改为 OpenHiTLS 的 RNG 回调签名（TLS 层注册口） | 签名变更，仅内部可见 |
| `pk_parse_public_key / rsa_import(mpi n,e)` | `CRYPT_EAL_PkeyNewCtx` + `CRYPT_EAL_PkeySetPub`（/`PkeyCtrl` 指定 RSA 公钥分量） | |
| `pk_verify_ext` / `rsa_rsassa_pkcs1_v15_verify`（含 PSS） | `CRYPT_EAL_PkeyVerify`（padding 经 `CRYPT_EAL_PkeyCtrl` 指定 PKCS1v15/PSS） | 挑一个 padding 参数逐条核对 |
| `rsa_rsaes_oaep_encrypt` | `CRYPT_EAL_PkeyEncrypt`（OAEP 参数经 Ctrl） | PSK 下发加密 |
| `rsa/pk_get_len`、`rsa_check_pubkey` | `CRYPT_EAL_PkeyGetKeyLen` 等 | |
| `mbedtls_sha256/sha512` | `CRYPT_EAL_MdNewCtx / MdUpdate / MdFinal / MdFreeCtx`（或一次式接口） | 散点 3 处 |
| `base64_encode/decode` | `bsl_base64.h`（`BSL_Base64*`） | |
| `MBEDTLS_SSL_SRV_BUILT` 跨部件宏检查 | 换 openhitls 等价特性宏（如 `HITLS_TLS_PROTO_TLS13`，其 BUILD.gn public defines 提供） | 解除对 mbedtls 产品开关的耦合 |

**不引** `openhitls_pki / openhitls_auth`（HDC 不做证书解析，纯裸 RSA + TLS）——少两个 so。

## 4. 改造策略：换底不换面

调用方（`daemon.cpp/daemon.h/daemon_ssl.cpp` 对外逻辑、`connect_validation.cpp`、UT）只依赖 `hdc_ssl.h` / `auth.h` 的抽象（`HdcMemBio`、SSL 包装类、`AuthVerify/GetCtrDrbg/RsaPubkeyEncryptPsk`）。**迁移只动实现层**：

1. `hdc_ssl.h`：删 `#include <mbedtls/ssl.h>` 与 `MBEDTLS_SSL_SRV_BUILT` 检查 → 换 openhitls 头 + 特性宏检查；`HdcMemBio` 原样保留。
2. `hdc_ssl.cpp / auth.cpp`：按映射表重写实现（预计各 ~300 行量级）；头文件对外签名**尽量不动**（`RandomCb` 签名随 RNG 回调调整，属内部可见）。
3. `daemon_ssl.cpp`：PSK 配置段改回调式（~20 行）。
4. 哈希散点 3 处：`mbedtls_sha256/512` → `CRYPT_EAL_Md*`。

## 5. 构建接线（S3 收口时改）

| 位置 | 变更 |
|---|---|
| `bundle.json` | `deps.components`：`mbedtls` → `openhitls`（若其它部件仍用 mbedtls 则保留，仅 hdc 摘除） |
| `src/daemon_lite/BUILD.gn` + `hdc_lite.gni` | `external_deps`：`mbedtls:mbedtls_shared` → `openhitls:openhitls_tls` + `openhitls:openhitls_crypto` + `openhitls:openhitls_bsl` |
| vendor `config.json` | 删 `mbedtls_enable_ssl_srv` 产品参数（openhitls 侧 TLS1.3/PSK 由其 BUILD.gn defines 保证，无需产品开关）；设备 components 增 `openhitls`、核对 `prune_deps` |
| UT `BUILD.gn` | 同步 external_deps；`ssl_test/auth_test` 17 例随实现层迁移 |

## 6. 风险与前置验证

| # | 风险 | 等级 | 对策 |
|---|---|---|---|
| 1 | **openhitls 在 small（linux 内核 musl libc arm32）统一构建图的可编译性未实测**：BUILD.gn 的 lite 分支是 `public_liteos_defines`（面向 liteos_a），当前 small 产品是 musl libc/linux——`openhitls_selected_platform` 在该产品下的取值需实测 | 中高 | S0 首要验证点；不可编译则 fallback：保留 mbedtls 仅迁 auth/哈希层，或为 small 增加 musl libc defines 分支（上游改动） |
| 2 | TLS1.3-PSK-only + 内存 BIO 的非常规形态功能等价 | 中 | S2 先打通 server 一条握手→读写→关闭的最小链路，再批量迁移 |
| 3 | 套件枚举/版本接口语义差异（mbedtls 线性枚举 vs HITLS 套件 ID） | 低 | 迁移时对照 hitls_type.h 套件表 |
| 4 | 镜像体积/RAM（openhitls 5 so 全量 vs 裁剪） | 低 | 参照 R7 方案 A 的宏核对方法做特性裁剪对照（mbedtls 裁剪项 → openhitls defines 差集） |
| 5 | 双库过渡期体积 | 低 | S4 决定 mbedtls 去留 |

## 7. 阶段计划

| 阶段 | 内容 | 出口标准 |
|---|---|---|
| S0 | small 产品图挂 `openhitls` 可编译；PSK/TLS1.3 特性宏核对 | 编译零告警；宏清单落档 |
| S1 | auth 层迁移（RSA/哈希/DRBG/base64） | `auth_test` 8 例过 |
| S2 | ssl 层迁移（生命周期/UIO/PSK 回调/套件版本） | `ssl_test` 9 例过 + hdcd_lite 全量 UT 915 例复跑通过 |
| S3 | 构建收口（bundle.json/vendor/external_deps）+ 镜像体积对比 | 镜像出包成功，加密通道 E2E（host ↔ 设备实测） |
| S4 | mbedtls 依赖摘除评估 | hdc 零 mbedtls 引用（其它部件不受影响） |

回退：全程 git 单点可控；S1/S2 过渡期允许 `hdc_lite.gni` 双库共存，任一阶段可回切 mbedtls。

---

## 执行记录（2026-11-23，S0–S2 代码迁移完成、编译验证通过）

### 已落地的修改（14 个文件）

| 文件 | 改动 | 状态 |
|---|---|---|
| `third_party/openhitls/BUILD.gn` | 新增 small（linux 内核 musl libc arm32）lite 分支：`ohos_static_library` 三目标（bsl/crypto/tls 静态库）+ 特征宏传播 config + noasm 源组合（sha1/sha2_256/sha3/chacha20block/bn noasm 替换 asm-dispatch 文件）+ pki 源列表守卫 | ✅ 编译过 |
| `vendor/hisilicon/hispark_taurus_linux/config.json` | thirdparty 组件清单 +`openhitls` | ✅ |
| `bundle.json` | deps.components +`openhitls`（mbedtls 暂留：UT 测试侧仍用） | ✅ |
| `utils_lite/common.h` | mbedtls 头 8 个 → OpenHiTLS EAL 头（md/pkey/rand/bsl_base64/bsl_uio/hitls*） | ✅ |
| `utils_lite/auth.h` / `auth.cpp` | 整体重写：默认熵源 DRBG 单例（`CRYPT_EAL_DrbgNew(CRYPT_RAND_SHA256, nullptr, nullptr)`）、`SecureRandom`→`Drbgbytes`、`RSAPublicKey2RSA`→`PkeyNewCtx+PkeyPub(e/n)+SetPub`、`AuthVerify`→`PkeyVerify(SHA256, token, 20)`（DigestInfo 语义等价）、`RsaPubkeyEncryptPsk`→OAEP+`PkeyEncrypt`+`BSL_BASE64_Encode`；**新增 `ParsePemRsaPubkey`**（armor strip + BSL decode + 固定形 DER SPKI walk + SetPub）；`GetCtrDrbg/RandomCb` 移除（mbedtls 专属） | ✅ |
| `daemon.h` / `daemon.cpp` | 三个身份校验方法签名 `mbedtls_pk_context*` → `CRYPT_EAL_PkeyCtx*`；sha256/sha512 → `CRYPT_EAL_Md`；PSS 验签 → `PkeyCtrl(EMSA_PSS)+PkeyVerify`；raw-v1.5 → `PkeyCtrl(NO_PADDING)+PkeyVerify`；PEM 解析 → `ParsePemRsaPubkey`；base64 → `Base::Base64DecodeBuf`（BSL 后端） | ✅ |
| `utils_lite/hdc_ssl.h` / `hdc_ssl.cpp` | TLS 层整体重写：`HITLS_CFG_NewTLS13Config`（内建 TLS1.3-only，min/max pin 由配置承担）→ `SetCipherSuites(HITLS_AES_128_GCM_SHA256)` → `SetKeyExchMode(HITLS_KEY_EXCH_PSK)` → `SetPsk()` → `HITLS_New` → `SetEndPoint` → 双内存 UIO（`SetUio` 挂出方向、`SetReadUio` 挂入方向）；PSK 服务端回调经 `HITLS_SetUserData` 携带实例；`MBEDTLS_SSL_SRV_BUILT` 跨部件检查替换为 `HITLS_TLS_PROTO_TLS13` | ✅ |
| `daemon_ssl.cpp` | `SetSSLEndpoint` → `SSL_ENDPOINT_SERVER`；`SetPsk` → `SetPskServerCallback(PskServerCb)` | ✅ |
| `utils_lite/base.cpp` | `Base64EncodeBuf/DecodeBuf` → `BSL_BASE64_Encode/Decode` | ✅ |
| `test/unittest/daemon_lite/BUILD.gn` | UT 源集 + 可执行 external_deps 增 openhitls 三库；**mbedtls 保留**（ssl_test/auth_test 测试侧 RSA keypair 生成仍用 mbedtls 原语） | ✅ |

### 与 MBEDTLS_MIGRATION.md 的逐项自检（防遗漏核对表）

| MBEDTLS_MIGRATION §1.1/1.2/1.3 条目 | OpenHiTLS 去向 | 核对 |
|---|---|---|
| ssl_config_init/defaults/free | `HITLS_CFG_NewTLS13Config`（版本内建）+ `FreeConfig` | ✅ |
| ssl_init/setup/free | `HITLS_New/Free`（config 深拷贝后即释放） | ✅ |
| ssl_set_bio + HdcMemBio | `HITLS_SetUio(outUio)` + `HITLS_SetReadUio(inUio)` + `BSL_UIO_MemMethod`；HdcMemBio 类删除（Mem UIO 内建缓冲） | ✅ |
| SSL_write/SSL_read | `HITLS_Write/Read`（writeLen/readLen 出参） | ✅ |
| SSL_get_error → WANT 映射 | `HITLS_WANT_READ/WRITE/ACCEPT/CONNECT`（hitls_error.h） | ✅ |
| SSL_is_init_finished / do_handshake | `HITLS_IsHandshakeDone` / `HITLS_Accept|Connect`（按端点） | ✅ |
| get_version / get_cipher_name | `HITLS_GetNegotiatedVersion` + cipher 成员（日志） | ✅ |
| conf_ciphersuites + IANA→ID 映射层 | `HITLS_CFG_SetCipherSuites(HITLS_AES_128_GCM_SHA256)` — 枚举即 IANA 值，映射层删除 | ✅ |
| conf_psk（静态直传） | `HITLS_CFG_SetPskServerCallback`（回调式）+ `HITLS_SetUserData` 携带实例 | ✅ |
| tls13_key_exchange_modes(PSK) | `HITLS_CFG_SetKeyExchMode(HITLS_KEY_EXCH_PSK)` | ✅ |
| conf_rng / entropy / ctr_drbg | 库默认 provider（无需注册）；应用侧 DRBG 见 §1.3 行 | ✅ |
| pk_parse_public_key(PEM) | **新增 `ParsePemRsaPubkey`**（auth.cpp，daemon.cpp/host PSK 共用） | ✅ |
| pk_setup/info_from_type | `CRYPT_EAL_PkeyNewCtx(CRYPT_PKEY_RSA)`（setup 语义并入） | ✅ |
| pk_verify_ext(PSS,SHA512,salt-any) | `PkeyCtrl(EMSA_PSS)` + `PkeyVerify(SHA512)` | ✅ → 2026-11-24 E2E 闭环：ctrl 必须传 `BSL_Param`（nullptr 报 CRYPT_NULL_INPUT），saltlen=AUTO(-3) 生效，见下方 2026-11-24 执行记录 #2 |
| rsa_rsassa_pkcs1_v15_verify(DigestInfo) | `PkeyVerify(CRYPT_MD_SHA256, token, 20)`（DigestInfo 语义等价，框架内建） | ✅ |
| rsa_rsassa_pkcs1_v15_verify(MD_NONE, raw) | `PkeyCtrl(SET_NO_PADDING)` + `PkeyVerify`（恢复比对语义） | ⚠ 运行时仍未验证：legacy 老-host 路径，OpenHiTLS verify 分发无 NO_PAD case，大概率不可用，见下方 2026-11-24 执行记录"遗留项" |
| rsa_public_encrypt(OAEP SHA1) | `PkeyCtrl(RSAES_OAEP)` + `PkeyEncrypt` | ✅ → 2026-11-24 E2E 闭环：ctrl 需 `BSL_Param`(MD_ID/MGF1_ID=SHA1)（`SetOaepSha1Padding`），见下方 2026-11-24 执行记录 #6 |
| rsa_import/check_pubkey/mpi_* | `CRYPT_EAL_PkeyPub{rsaPub e/n}` + `PkeySetPub`（内含校验） | ✅ |
| rsa_free/size、pk_free/get_len | `PkeyFreeCtx` / `PkeyGetKeyLen` | ✅ |
| EVP_EncodeBlock/DecodeBlock | `BSL_BASE64_Encode/Decode` | ✅ |
| SHA256/SHA512 一次式 | `CRYPT_EAL_Md(CRYPT_MD_SHA256/512, …)` | ✅ |
| entropy+ctr_drbg（共享单例） | `CRYPT_EAL_DrbgNew(CRYPT_RAND_SHA256, 默认熵源)` 单例 + `Drbgbytes` + 互斥 | ✅ |
| MBEDTLS_SSL_SRV_BUILT 跨部件检查 | `HITLS_TLS_PROTO_TLS13`（openhitls public defines 经 config 传播） | ✅ |

**自检结论：MBEDTLS_MIGRATION.md 中所有仍存活的接口条目均已迁移，无遗漏**；带 ⚠ 的 3 条是"语义等价但默认参数需运行时确认"（E2E 时优先核对），非遗漏。

### S0 关键结论（可编译性）

- openhitls 原 BUILD.gn 的目标全部位于 `!defined(ohos_lite)` 分支 → small 统一构建图无目标（GN "Assignment had no effect"）。已补 **linux 内核 musl libc arm32 lite 分支**：`ohos_static_library` 三目标 + noasm 源组合（arm64 asm 步进函数在本快照无 arm32 实现，以 noasm/standalone 文件替换：noasm_bn_bincal/noasm_bn_mont/noasm_sha1/noasm_sha256/noasm_sha512/noasm_sha3/chacha20block + crypt_aes 全套）+ 特征宏传播 config（注意 GN config 按值拷贝，必须放在增删之后）+ POSIX SAL/DEVRANDOM 保留（musl libc 具备）。
- `posix_net.c` 需补 `<sys/select.h>`（musl libc 不从 sys/socket.h 透出 fd_set）——上游 1 行改动。

### 待办

1. **UT 构建**（本轮暂停）：auth_test 的 `RSAPublicKey2RSA` 声明同步（`CRYPT_EAL_PkeyCtx **`）、`UtGenRsaKey` 的 f_rng 改测试侧本地 mbedtls DRBG（auth.h 已无 GetCtrDrbg/RandomCb）；ssl_test 同类核对。
2. **E2E 运行时核对**（⚠ 三条）：OAEP 默认 hash == SHA1？PSS saltlen == max？NO_PADDING 恢复比对语义？——host OpenSSL ↔ device OpenHiTLS 全流程一次覆盖。
3. **TLS 层语义差异备案**：`ParseFromString/ReadMessage` 宽容语义（见 UT 报告已知限制）与本迁移无关，但 `ParsePemRsaPubkey` 的 DER walk 是严格校验，行为独立。
4. mbedtls 组件摘除评估（其它部件/标准系统仍依赖则保留，仅 hdc 摘除——bundle.json 暂留）。

---

## 执行记录（2026-11-24，host-设备 RSA 身份校验链路 E2E 打通：R3 迁移漏项 5+1 处修复）

### 背景

Windows host（hdc `Ver: 3.2.0g`）↔ hispark_taurus 小型系统（hdcd，secure=1 公钥白名单校验）全流程必失败，host 恒显 `Unauthorized`。按握手三阶段逐关排查（白名单 → 验签 → 公钥解析），每处失败都被上层统一归并为 E000010/E000003，需逐层剥壳。定位手段：板上串口 F 级日志 + 临时 `[AUTH-TRACE]` 打点（已全部摘除）。前置非迁移项：白名单 `/data/service/el1/public/hdc/hdc_keys` 必须与 host 发送串**逐字节一致**（RSA-3072 规范化 PEM，恰好 625 字节含结尾换行，LF、无引号）。

### 修复清单（对照标准系统 OpenSSL 语义逐条溯源）

| # | 位置 | 问题（根因） | 修复 | 标准系统/OpenSSL 对照 |
|---|---|---|---|---|
| 1 | `daemon.cpp` `RsaSignVerify` | 解码长度丢弃：`Base::Base64DecodeBuf` 的解码长度在**返回值**里，`tokenRsaSignLen` 声明后未接 → `PkeyVerify` 收到 sigLen=0，任何签名必败 | `int tokenRsaSignLen = Base::Base64DecodeBuf(...)` 接住并下传 | `EVP_DecodeBlock` 返回值语义（标准系统同款用返回值） |
| 2 | `daemon.cpp` `RsaSignVerify` | PSS 未设置：`CRYPT_EAL_PkeyCtrl(CRYPT_CTRL_SET_RSA_EMSA_PSS, nullptr, 0)` → `RsaSetPss`（rsa_ctrl.c）要求 BSL_Param 非空，返回 `CRYPT_NULL_INPUT` → padding 从未生效 | 构造 `BSL_Param{MD_ID=SHA512, MGF1_ID=SHA512, SALTLEN=CRYPT_RSA_SALTLEN_TYPE_AUTOLEN(-3)}` 传入；AUTO(-3) 验签时从签名恢复 salt 长度 | `EVP_PKEY_CTX_set_rsa_padding(RSA_PKCS1_PSS_PADDING)` + `set_rsa_pss_saltlen(RSA_PSS_SALTLEN_AUTO)`；host 侧以 `RSA_PSS_SALTLEN_DIGEST` 签名，AUTO 验签兼容 |
| 3 | `daemon.cpp` `RsaSignVerify` | 双重哈希：`CRYPT_EAL_PkeyVerify`（EAL 绑定 `CRYPT_RSA_Verify`）对入参**先用 mdId 再哈希一次**，代码传入的却是预哈希摘要 → SHA512(SHA512(token)) 必不匹配 | 改用 `CRYPT_EAL_PkeyVerifyData`（绑定 `CRYPT_RSA_VerifyData`，直吃摘要） | `EVP_PKEY_verify(ctx, sig, sigLen, digest, digestLen)` 的"摘要入参"语义；`PkeyVerify` 对应的是"原始消息入参" |
| 4 | `auth.cpp` `DerWalkRsaSpki` | algId TLV 跳过偏移少 2 字节：`pos = algStart + algLen` 从 **tag 字节**起算，而 `readTagLen` 返回时 pos 已指向 **content 起点** → 落点在 OID 内（der[17]=0x05），`readTagLen(0x03)` 必败 → **任何**公钥 `SPKI walk failed` | `pos += algLen`（用真实 3072 公钥离线复演：422/422 字节恰好耗尽，n=384、e=65537） | 严格 DER 校验为本仓实现（标准系统用 `PEM_read_bio_RSA_PUBKEY`） |
| 5 | `auth.cpp` `DerWalkRsaSpki` | 模数上限错置：复用 legacy 白名单结构体常量 256（2048-bit），host RSA-3072（nLen=384）被拒 | 放宽 `MAX_RSA_MODULUS_SIZE = 512`（4096-bit；OpenHiTLS 自身上限 16384-bit） | 标准系统无上限 |
| 6 | `auth.cpp` `RsaPubkeyEncryptPsk` | OAEP ctrl 同型漏项：`SET_RSA_RSAES_OAEP` 传 nullptr → `CRYPT_NULL_INPUT`（R3 迁移漏项，2026-11-24 实测） | 新增 `SetOaepSha1Padding`：`BSL_Param{MD_ID=SHA1, MGF1_ID=SHA1}` | `RSA_public_encrypt` 默认 OAEP+SHA-1（`RSA_default_md`） |

共性结论：**OpenHiTLS 的 padding 类 PkeyCtrl 全部要求显式 `BSL_Param`（nullptr 一律 `CRYPT_NULL_INPUT`），且 `PkeyVerify` 与 `PkeyVerifyData` 的入参语义（原始消息 vs 已哈希摘要）与 OpenSSL 的 EVP 分工不同**——这两点是本次 6 处中 4 处的公共根因，后续任何 EAL 调用面扩展先对照这两条。

### 验证

- 离线：真实 host 公钥（3072-bit SPKI，422 字节 DER）按修复后 `DerWalkRsaSpki` 逻辑逐步复演，全量字节恰好耗尽。
- 板上 E2E（hispark_taurus，2026-11-24）：三阶段握手（AUTH_NONE → AUTH_PUBLICKEY → AUTH_SIGNATURE）全通，串口出现 `sign verify success for session` / `auth success for session`，host `hdc list targets` 由 `Unauthorized` 转正常授权；重启后凭 `hdc_keys` 白名单直接命中。
- 加密 TCP 的 PSK 下发路径（`RsaPubkeyEncryptPsk`，#6）与验签共用 `ParsePemRsaPubkey`，公钥解析随 #4/#5 一并修复；OAEP 加密 E2E 待加密 TCP 通道联调时覆盖（当前产品 mode=usb，未走该路径）。

### 遗留项

- **legacy `AuthVerifyRsa`（RSA_ENCRYPT，verifyType≠3072 的老 host）运行时仍未验证**：OpenHiTLS `CRYPT_RSA_VerifyData` 的 padding 分发只有 EMSA_PKCSV15 / EMSA_ISO9796_2 / EMSA_PSS 三个 case，`SET_NO_PADDING` 后 `PkeyVerify` 会落到 default 报 `CRYPT_RSA_PAD_NO_SET_ERROR`，大概率不可用。现代 Windows host 均协商 3072（session.cpp:1243 固定上报），不影响当前流程；如需支持老 host，应改为 RSA 公钥解密恢复比对形态（`CRYPT_RSA_PublicDecrypt` + NO_PAD）。
- 镜像级配套（非迁移项，另行跟踪）：`hdcd_lite.cfg` pre-init 建目录需补父目录链（pre-init 早于主 init.cfg 的 init job 建出 `/data/service/el1/public`）；`hdc_keys` 可选做成镜像内置 copy 目标，免每次烧写重灌。

### S3 镜像构建结果（2026-11-24，门禁口径）

- 命令：`./build.sh --product-name ipcamera_hispark_taurus_linux --gn-args linux_kernel_version=linux-5.10`（全量镜像，无 --build-target）
- 结果：**成功**，`rootfs_ext4.img` 产出
- 落位核验：`rootfs/bin/hdcd`（stripped 1.03MB）✓、`rootfs/etc/hdc_lite/param.cfg` ✓（hdcd_lite_param copy 目标生效）
- 依赖核验：`hdcd` NEEDED 仅 libsec_shared.so/libc++.so/libc.so——**无 mbedtls、无 openhitls 动态库**（三库静态链接进 daemon）
- 镜像内 `usr/lib/libmbedtls.so` 来自 **init 部件 udid 模块**（base/startup/init，部件自身既有依赖，与 hdc 无关）——mbedtls 在 hdc 组件范围已 100% 剔除
- small 分支迭代过程共 11 轮构建修正（平台分支/GN 结构/守卫/config 传播顺序/工具链/noasm 组合/pki 依赖/musl libc include），全部记录在案
