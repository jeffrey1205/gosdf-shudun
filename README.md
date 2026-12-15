# gosdf-shudun — 数盾 PCI-E 密码卡厂商接口扩展包

`github.com/jeffrey1205/gosdf-shudun`

基于 [`github.com/jeffrey1205/gosdf`](https://github.com/jeffrey1205/gosdf) 的扩展包，封装数盾科技 PCI-E 密码卡（SJK1750-G / PEM101，`sdcrypto.h` + `libsdlccmcrypto.so`）的厂商管理/扩展接口：

- 设备句柄类 `SD_*`：用户管理、设备初始化、KEK 生成/删除、密钥状态查询、密钥备份/恢复、管理员恢复授权
- 会话/密钥句柄类扩展：厂商 HMAC（`SDF_HMACInit/Update/Final`）与 CBC-MAC 零 IV 封装

`gosdf` 核心不绑定任何厂商私有接口；本包通过 gosdf 的 `Device.Symbol` 与 `Device/Session/Key.NativeHandle()` 逃生口，在运行时按名解析符号并由包内 cgo 桥按真实原型调用。构建期**不链接**厂商动态库，无密码卡/无驱动也可编译和跑无卡单测。

```sh
go get github.com/jeffrey1205/gosdf-shudun
```

依赖 `github.com/jeffrey1205/gosdf`（需包含 `Symbol`/`NativeHandle` 逃逸口与 `Key.CBCMAC`/`CBCMACM3` 零 IV 接口，当前固定为 `v0.0.0-20261215135823-c23fd190ab10`）。

## 快速上手

```go
dev, err := shudun.Open("/path/to/libsdlccmcrypto.so")
if err != nil {
    log.Fatal(err)
}
defer dev.Close()

// 可选:启动时检查厂商符号是否齐全
if missing := dev.MissingSymbols(); len(missing) != 0 {
    log.Fatalf("missing vendor symbols: %v", missing)
}

// 首次使用:出厂态 -> 初装态 -> 创建 3 个管理员 -> 就绪态
pin := []byte("12345678")
_ = dev.GenerateDeviceKey(pin)
for i, serial := range []string{"UKADMIN01", "UKADMIN02", "UKADMIN03"} {
    if _, err := dev.HostUserAdd(serial, pin, uint32(i)); err != nil {
        log.Fatal(err)
    }
}

// 两个管理员登录进入管理态
if err := dev.LoginManagement(
    shudun.AdminCredential{Serial: "UKADMIN01", Password: pin},
    shudun.AdminCredential{Serial: "UKADMIN02", Password: pin},
); err != nil {
    log.Fatal(err)
}

// 生成 KEK(索引 1~512,位长 128 或 256)
if err := dev.GenerateKEK(1, 128); err != nil {
    log.Fatal(err)
}
status, err := dev.GetKeyStatus(shudun.KeyTypeKEK) // 512 字节,按索引排列的原始状态字节
```

### 备份与恢复密钥

```go
backup, err := dev.BackupKeyData() // 管理态;2MiB 起步,不足自动倍增重试;返回原始 keybk 字节流
if err != nil {
    log.Fatal(err)
}

// 同卡恢复:管理态 + 卡内不存在待恢复的密钥
// 异卡恢复(B 卡):初装态/管理态下先用源卡 A 的两个管理员完成恢复授权
if err := dev.LoginManagement(
    shudun.AdminCredential{Serial: "UKADMIN01", Password: pin},
    shudun.AdminCredential{Serial: "UKADMIN02", Password: pin},
); err != nil {
    log.Fatal(err)
}
if err := dev.RecoveryKeyData(backup); err != nil {
    log.Fatal(err)
}
// 可选:取消恢复授权
_ = dev.RecoverAuthorizeCancel()
```

异卡恢复时先调用 `CompleteRecoverAuthorize`（两次授权并校验授权管理员数为 2）：

```go
if err := dev.CompleteRecoverAuthorize(
    shudun.AdminCredential{Serial: "UKADMIN01", Password: pin},
    shudun.AdminCredential{Serial: "UKADMIN02", Password: pin},
); err != nil {
    log.Fatal(err)
}
```

> 注意：`SD_HostAdministratorRecoverAuthorize` 才是恢复授权接口。接口文档 PDF 3.10.13 将其名误写为 `SD_HostAdminConfigAuthorize`（后者是另一项管理员配置授权，本包未封装）。

### HMAC

厂商 `SDF_HMACInit` 要求 `uiAlgID = SGD_HMAC_SM3 = 0x00100001`。gosdf 的 `Key.HMAC/NewHMAC` 只接受 `SGD_SM3_HMAC=0x08`/`SGD_SHA256_HMAC=0x10` 并映射为杂凑标识，**不能用于本卡**；请使用本包接口。

```go
sess, err := dev.NewSession()
if err != nil {
    log.Fatal(err)
}
defer sess.Close()

key, err := sess.Gosdf().ImportKey(rawKey) // 也可用 GenerateKeyWithKEK / ImportKeyWithKEK
if err != nil {
    log.Fatal(err)
}
defer key.Destroy()

mac, err := sess.HMAC(key, shudun.AlgHMACSM3, data) // 自动按 16KiB 分块 Update

// 多步式
h, err := sess.NewHMAC(key, shudun.AlgHMACSM3)
err = h.Update(part1)
err = h.Update(part2) // 空切片跳过,超过 16KiB 自动分块
mac, err = h.Final()  // 64 字节缓冲,按设备返回长度截取(SM3 预期 32 字节)
```

### CBC-MAC

gosdf 的 `Key.CBCMAC` / `Key.CBCMACM3` 已固定 16 字节全零初始 IV，调用方无需传 IV（gosdf 旧名 `MAC`/`MACM3` 已重命名，原签名带 IV 的调用需同步修改）。本包提供带长度检查的薄封装，单次数据上限 16KiB：

```go
mac, err := shudun.CBCMAC(key, gosdf.SM4_MAC, data)    // 数据 ≤ 16384 字节
mac3, err := shudun.CBCMACM3(key, gosdf.SM4_MAC, data) // ISO9797-M3 填充后 CBC-MAC
```

- 算法标识仅支持 SM1_MAC/SM4_MAC/SM7_MAC（与 gosdf 常量一致）；AES/DES/3DES 的 MAC 在厂商头文件中被注释禁用。
- `CBCMACM3` 填充后长度会增加（至多两个分组），如有需要由调用方再确认填充后总长。
- 厂商 `.so` 未导出 `SDF_CalculateMACInit/Update/Final`，gosdf 的多步 `NewMAC` 在本卡上不可用；多块链式需自行按 IV 语义拆分（本包未封装）。

## 接口清单

### 设备/用户管理（设备句柄）

| 本包方法 | 厂商符号 | 说明 |
|---|---|---|
| `Open(path)` / `Close()` | `SDF_OpenDevice/CloseDevice`(经 gosdf) | 打开厂商动态库并打开设备；绑定 18 个符号，缺失不阻止 Open |
| `Symbols()` / `MissingSymbols()` | `dlsym` | 查看符号绑定状态，启动时可 fail-fast |
| `Gosdf()` | — | 返回底层 `*gosdf.Device`，用于标准 SDF 操作 |
| `EnumUkey()` | `SD_HostEnumUkey` | 枚举 Ukey（序列号、角色标志 0x01~0x03 管理员 / 0x04~0x0a 操作员、名称） |
| `GenerateDeviceKey(pwd)` | `SD_GenerateDeviceKey` | 出厂态→初装态；口令 8~16 字节 |
| `HostUserAdd(serial,pwd,index)` | `SD_HostUserAdd` | 创建用户；索引 0~2 管理员，3~9 操作员 |
| `HostUserLogin(role,serial,pwd)` | `SD_HostUserLogin` | 连续两个管理员登录→管理态；一个操作员登录→工作态 |
| `LoginManagement(a,b)` | `SD_HostUserLogin` ×2 | 便捷方法，校验返回管理员数=2 |
| `HostUserLogout()` | `SD_HostUserLogout` | 返回就绪态 |
| `DevLogInStatus()` | `SD_GetDevLogInStatus` | 0 出厂、1 初装、2 就绪、3 工作、4 管理、5 无访、6 结束 |
| `DevAllStatus()` | `SD_GetDevAllStatus` | 访问态/登录态/管理员与操作员数量 |

`serial` 为空表示主机端只有一个 Ukey（传 NULL）；长度上限 31 字节且禁止内嵌 NUL。口令统一校验 8~16 字节（厂商文档对登录口令有 8~15 字节写法，具体以设备为准）。

### 密钥管理与备份恢复（设备句柄）

| 本包方法 | 厂商符号 | 说明 |
|---|---|---|
| `GenerateKEK(index,bits)` | `SD_GenerateKEK` | 管理态/无访态；索引 1~512；位长仅 128/256 |
| `DeleteKEK(index)` | `SD_DeleteKEK` | 管理态/无访态 |
| `GetKeyStatus(keyType)` | `SD_GetKeyStatus` | 管理态或工作态；返回按索引排列的原始字节数组 |
| `GetKeyNum()` | `SD_GetKeyNum` | 各类密钥数量 |
| `BackupKeyData()` | `SD_BackupKeyData` | 管理态/无访态；2MiB 起步，`SDR_NOBUFFER` 自动倍增重试，上限 64MiB；输出与厂商 `managetool` 的 `keybk` 文件兼容 |
| `RecoveryKeyData(data)` | `SD_RecoveryKeyData` | 管理态/无访态，且卡内不存在待恢复的密钥 |
| `RecoverAuthorize(serial,pwd)` | `SD_HostAdministratorRecoverAuthorize` | 单次授权，返回累计已授权管理员数；要求初装态或管理态 |
| `CompleteRecoverAuthorize(a,b)` | 同上 ×2 | 校验授权管理员数=2 |
| `RecoverAuthorizeCancel()` | `SD_HostAdministratorRecoverAuthorizeCancel` | 取消恢复授权 |

`KeyType` 取值按头文件宏定义与接口文档：`KeyTypeSession=1`（会话密钥）、`KeyTypeKEK=2`、`KeyTypeINKey=3`、`KeyTypeSM2=4`、`KeyTypeRSA=5`（厂商头文件函数注释里的 2/3/4/5 顺序有误）。

`GetKeyStatus` 返回长度：会话密钥 4096、KEK 512、INKEY 1024、SM2 512、RSA 256 字节（每索引 1 字节；编码见厂商手册，例如 KEK 字节值 N 表示 `N*8` 字节长度）。厂商接口无输出长度参数，本包内部使用 8KiB 缓冲防止越界；`managetool` 的 1KiB 栈缓冲不要照抄。

### 会话与扩展算法

| 本包方法 | 对应厂商符号 | 说明 |
|---|---|---|
| `NewSession()` / `Session.Close()` | `SDF_OpenSession/CloseSession`(经 gosdf) | 打开/关闭会话 |
| `Session.Gosdf()` | — | 底层 `*gosdf.Session`（`ImportKey` 等） |
| `NewHMAC(key,alg)` / `Session.HMAC(...)` | `SDF_HMACInit/Update/Final` | `alg` 通常传 `AlgHMACSM3=0x00100001`；`Update` 自动按 16KiB 分块 |
| `CBCMAC(key,alg,data)` / `CBCMACM3(...)` | `SDF_CalculateMAC`(经 gosdf) | 固定全零 IV；校验数据 ≤16KiB |

HMAC 生命周期：`Key.Destroy()` 后 `NewHMAC` 返回包装 `SDR_KEYNOTEXIST` 的错误；会话关闭后 `Update/Final` 返回包装 `SDR_NOTSUPPORT` 的错误；`Final` 成功后再调用 `Update/Final` 返回 `SDR_STEPERR`。同一 `Session` 上不要交叉执行多个多步运算。

## 错误约定

所有方法返回 Go `error`；设备返回码包装为 `gosdf.RV`，可用 `errors.Is` 判定：

```go
_, err := dev.GetKeyNum()
if errors.Is(err, gosdf.SDR_NOTSUPPORT) { /* 符号缺失/设备已关闭 */ }
if errors.Is(err, shudun.SDR_STATEERR) { /* 状态不满足(如未进入管理态) */ }
if errors.Is(err, shudun.SDR_USERAUTH) { /* 用户认证失败 */ }
```

本包补充厂商扩展错误码常量（`SDR_PRKRELEASERERR=0x01000020` ~ `SDR_SELFCHECK=0x01000033`、MCU 错误码 `0x01000050`~`0x01000053`），标准码沿用 `gosdf.SDR_*`。

## 状态与调用约束

- 设备状态：`0 出厂 → 1 初装 → 2 就绪 → 3 工作/4 管理`，`5 无访态`；管理类操作（生成/删除 KEK、备份/恢复密钥）要求 **管理态或 无访态**；恢复授权允许 **初装态或管理态**（接口文档写初装态，工具实测两者均可）。
- 进入管理态需要 **两个不同管理员** 各登录一次；单管理员不会被拒绝但不会进入管理态，`LoginManagement` 会校验 `adminCount==2`。
- 异卡恢复流程：目标卡出厂态先 `GenerateDeviceKey` 进初装态 → `CompleteRecoverAuthorize`（源卡两个管理员 Ukey）→（如需同时恢复用户信息，先 `SD_RecoveryUserData`；本包未封装）→ 两个管理员登录进管理态 → `RecoveryKeyData` → `RecoverAuthorizeCancel`。
- 与 gosdf 相同，`Device`/`Session` 不做并发保护，禁止多线程共用；备份/恢复文件为敏感数据，请自行安全存储。
- 未纳入本包（后续按需扩展）：`EnvelopedECCKey` 相关导入密钥对接口、`SD_BackupUserData/RecoveryUserData/BackupAllData/RecoveryAllData`、`SD_SetNoVisitState/SetIsVisitState`、产线/驱动类接口、AES/DES/3DES 算法、其余标准或私有 `SDF_*`。

## 部署条件

- 厂商动态库 `libsdlccmcrypto.so` 依赖 `libSKFInterface.so`（两者需在加载路径中，库内无 RPATH；可放 `/usr/local/lib` 并 `ldconfig`，或设置 `LD_LIBRARY_PATH`）。缺依赖时 `gosdf.Open` 返回 `SDR_OPENDEVICE`。
- PCI-E 密码卡需以 root 加载内核驱动 `SDPCIE_lccm.ko`（`insmod`），主机重启后需重新加载；管理工具 `managetool` 可用于对照验证。
- 库本身加载失败/无硬件时，`Open` 返回错误；无卡单测使用包内 C 桩，不需要厂商动态库。

## 测试

```sh
go test -v ./...
```

- `cc` 可用时自动把 `testdata/shudun_stub.c` 编译为临时动态库并运行端到端桩测试（状态机、用户/KEK、备份自动扩容、恢复授权、HMAC 分块与算法常量校验、缺 HMAC 符号变体、CBC-MAC）。
- `cc` 不可用时相关测试自动 Skip；`TestABILayout` 与纯 Go 校验测试始终运行。
- 桩测试覆盖的是调用序列与 ABI 镜像，不替代真机验证；真机上仍需确认：`GetKeyStatus` 实际写入字节数、恢复流程状态切换顺序、备份不足返回码、HMAC 空消息行为等。

## 目录结构

```
abi.h          厂商结构体最小副本(pack(1): UKEYLIST/KEYNUM/DEVICEALLSTATUS)
abi_test.go    C 结构体尺寸断言
shim.h/shim.c  18 个厂商符号的类型化 C 调用桥(接收 dlsym 函数指针)
device.go      Open/Close、符号绑定与状态查询
native.go      cgo 边界与结构体/切片转换
user.go        SD_Host*/GenerateDeviceKey
keymgr.go      SD_GenerateKEK/DeleteKEK/GetKeyStatus/GetKeyNum
backup.go      SD_BackupKeyData/RecoveryKeyData
authorize.go   SD_HostAdministratorRecoverAuthorize*
session.go     Session 包装与 HMACer(AlgHMACSM3)
mac.go         CBCMAC/CBCMACM3 长度校验薄封装
types.go       状态/角色/密钥类型/UkeyInfo/KeyNum/DeviceAllStatus
errors.go      厂商扩展错误码与错误包装
validation.go  口令/序列号校验
testdata/shudun_stub.c  无卡测试桩
```
