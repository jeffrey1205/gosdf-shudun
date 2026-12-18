/* gosdf-shudun 无卡测试桩:导出 gosdf 生命周期所需符号 + 本模块 18 个厂商符号.
 * 行为确定性,内存内维护简易状态机:
 *   0 出厂 --SD_GenerateDeviceKey--> 1 初装 --SD_HostUserAdd x3--> 2 就绪
 *   2 就绪 --2 个管理员 SD_HostUserLogin--> 4 管理;--1 个操作员登录--> 3 工作
 *   管理态/无访态:SD_GenerateKEK/SD_DeleteKEK/SD_BackupKeyData/SD_RecoveryKeyData
 *   初始态/管理态:SD_HostAdministratorRecoverAuthorize
 * 口令固定 "12345678";Ukey 序列号见 SD_HostEnumUkey.
 * 定义 SHUDUN_STUB_OMIT_HMAC 时省略 SDF_HMAC* 符号(测试缺符号降级).
 *
 * 编译:cc -shared -fPIC -I. -o libshudun_stub.so testdata/shudun_stub.c
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "abi.h"

#define SDR_OK 0u
#define SDR_BASE 0x01000000u
#define SDR_KEYNOTEXIST (SDR_BASE + 0x00000008u)
#define SDR_KEYTYPEERR (SDR_BASE + 0x00000014u)
#define SDR_ENCDATAERR (SDR_BASE + 0x00000016u)
#define SDR_NOBUFFER (SDR_BASE + 0x0000001Cu)
#define SDR_INARGERR (SDR_BASE + 0x0000001Du)
#define SDR_OUTARGERR (SDR_BASE + 0x0000001Eu)
#define SDR_ALGNOTSUPPORT (SDR_BASE + 0x00000009u)
#define SDR_ALGMODNOTSUPPORT (SDR_BASE + 0x0000000Au)
#define SDR_PARDENY (SDR_BASE + 0x00000007u)
#define SDR_USERAUTH (SDR_BASE + 0x00000028u)
#define SDR_STATEERR (SDR_BASE + 0x00000025u)
#define SDR_OPENSESSION (SDR_BASE + 0x00000006u)
#define SDR_UNKNOWERR (SDR_BASE + 0x00000001u)
#define SDR_STEPERR (SDR_BASE + 0x00000010u)
#define SDR_INDEX_ERROR (SDR_BASE + 0x00000031u)

typedef uint32_t RV;
typedef void *HANDLE;

#define STUB_BACKUP_LEN (2u * 1024u * 1024u + 4096u)
#define STUB_PIN "12345678"

typedef struct {
    uint32_t state;
    int users;
    int logged_admins;
    int logged_role; /* 0 none, 1 admin, 2 operator */
    unsigned char logged_serial[2][32];
    int kek_present[513];
    unsigned int kek_bits[513];
    int kek_count;
    int auth_count;
    unsigned char auth_serial[2][32];
} stub_dev_t;

typedef struct {
    unsigned char key[64];
    uint32_t len;
} stub_key_t;

static uint32_t g_hmac_acc;
static uint32_t g_hmac_len;
static int g_hmac_active;

static uint32_t fnv1a(uint32_t h, const unsigned char *p, uint32_t n)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

static int pin_ok(const unsigned char *pwd, uint32_t len)
{
    return pwd != NULL && len == 8 && memcmp(pwd, STUB_PIN, 8) == 0;
}

static int admin_index(const unsigned char *serial)
{
    if (serial == NULL)
        return -1;
    if (strcmp((const char *)serial, "UKADMIN01") == 0)
        return 0;
    if (strcmp((const char *)serial, "UKADMIN02") == 0)
        return 1;
    if (strcmp((const char *)serial, "UKADMIN03") == 0)
        return 2;
    return -1;
}

/* ---------- gosdf 生命周期/密钥导入 ---------- */

RV SDF_OpenDevice(void **phDeviceHandle)
{
    stub_dev_t *d;
    if (phDeviceHandle == NULL)
        return SDR_INARGERR;
    d = (stub_dev_t *)calloc(1, sizeof(*d));
    if (d == NULL)
        return SDR_UNKNOWERR;
    d->state = 0;
    *phDeviceHandle = d;
    return SDR_OK;
}

RV SDF_CloseDevice(void *hDeviceHandle)
{
    free(hDeviceHandle);
    return SDR_OK;
}

RV SDF_OpenSession(void *hDeviceHandle, void **phSessionHandle)
{
    void *s;
    (void)hDeviceHandle;
    if (phSessionHandle == NULL)
        return SDR_INARGERR;
    s = calloc(1, 1);
    if (s == NULL)
        return SDR_OPENSESSION;
    *phSessionHandle = s;
    return SDR_OK;
}

RV SDF_CloseSession(void *hSessionHandle)
{
    free(hSessionHandle);
    return SDR_OK;
}

RV SDF_ImportKey(void *hSessionHandle, unsigned char *pucKey, uint32_t uiKeyLength,
                 void **phKeyHandle)
{
    stub_key_t *k;
    (void)hSessionHandle;
    if (pucKey == NULL || uiKeyLength == 0 || phKeyHandle == NULL)
        return SDR_INARGERR;
    k = (stub_key_t *)calloc(1, sizeof(*k));
    if (k == NULL)
        return SDR_UNKNOWERR;
    k->len = uiKeyLength > sizeof(k->key) ? (uint32_t)sizeof(k->key) : uiKeyLength;
    memcpy(k->key, pucKey, k->len);
    *phKeyHandle = k;
    return SDR_OK;
}

RV SDF_DestroyKey(void *hSessionHandle, void *hKeyHandle)
{
    (void)hSessionHandle;
    free(hKeyHandle);
    return SDR_OK;
}

/* ---------- 厂商扩展 AES / KEK 包装(确定性桩,仅验证调用桥与 IV 复制) ---------- */

RV SDF_GenerateKeyWithKEK(void *hSessionHandle, uint32_t uiKeyBits, uint32_t uiAlgID,
                          uint32_t uiKEKIndex, unsigned char *pucKey,
                          uint32_t *puiKeyLength, void **phKeyHandle)
{
    uint32_t len;
    uint32_t i;
    (void)uiAlgID;
    if (pucKey == NULL || puiKeyLength == NULL || phKeyHandle == NULL)
        return SDR_INARGERR;
    if (uiKeyBits != 128 && uiKeyBits != 256)
        return SDR_INARGERR;
    len = uiKeyBits / 8;
    if (*puiKeyLength < len)
        return SDR_OUTARGERR;
    for (i = 0; i < len; i++)
        pucKey[i] = (unsigned char)((uiKEKIndex * 37u + i * 13u + 5u) & 0xffu);
    *puiKeyLength = len;
    return SDF_ImportKey(hSessionHandle, pucKey, len, phKeyHandle);
}

RV SDF_ImportKeyWithKEK(void *hSessionHandle, uint32_t uiAlgID, uint32_t uiKEKIndex,
                        unsigned char *pucKey, uint32_t uiKeyLength, void **phKeyHandle)
{
    (void)uiAlgID;
    (void)uiKEKIndex;
    return SDF_ImportKey(hSessionHandle, pucKey, uiKeyLength, phKeyHandle);
}

RV SD_DeleteUserKeyPair(void *hDeviceHandle, uint32_t uiIndex, uint32_t uiKeyType)
{
    (void)hDeviceHandle;
    (void)uiIndex;
    (void)uiKeyType;
    return SDR_OK;
}

RV SD_DestroyINKey(void *hDeviceHandle, uint32_t uiIndex)
{
    (void)hDeviceHandle;
    (void)uiIndex;
    return SDR_OK;
}

static RV stub_crypt(int encrypt, void *hKeyHandle, uint32_t uiAlgID, unsigned char *pucIV,
                     const unsigned char *pucData, uint32_t uiDataLength,
                     unsigned char *pucOut, uint32_t *puiOutLength)
{
    stub_key_t *k = (stub_key_t *)hKeyHandle;
    uint32_t base = uiAlgID & 0xffffff00u;
    uint32_t mode = uiAlgID & 0xffu;
    unsigned char prev[16];
    unsigned char next[16];
    uint32_t off;
    int i;
    if (k == NULL || pucData == NULL || pucOut == NULL || puiOutLength == NULL)
        return SDR_INARGERR;
    if (base != 0x4000u && base != 0x10000u)
        return SDR_ALGNOTSUPPORT;
    if (mode != 1u && mode != 2u)
        return SDR_ALGMODNOTSUPPORT;
    if (uiDataLength == 0 || uiDataLength % 16u != 0)
        return SDR_INARGERR;
    if (*puiOutLength < uiDataLength)
        return SDR_OUTARGERR;
    if (mode == 2u && pucIV != NULL)
        memcpy(prev, pucIV, 16);
    else
        memset(prev, 0, 16);
    for (off = 0; off < uiDataLength; off += 16) {
        if (mode == 2u)
            memcpy(next, pucData + off, 16);
        for (i = 0; i < 16; i++) {
            unsigned char kk = k->key[(off + (uint32_t)i) % (k->len ? k->len : 1u)];
            unsigned char x = pucData[off + (uint32_t)i] ^ kk;
            if (mode == 2u)
                x ^= prev[i];
            pucOut[off + (uint32_t)i] = x;
        }
        if (mode == 2u)
            memcpy(prev, encrypt ? pucOut + off : next, 16);
    }
    if (mode == 2u && pucIV != NULL)
        memcpy(pucIV, prev, 16); /* 模拟厂商把链值写回 pucIV[in|out] */
    *puiOutLength = uiDataLength;
    return SDR_OK;
}

RV SDF_Encrypt(void *hSessionHandle, void *hKeyHandle, uint32_t uiAlgID,
               unsigned char *pucIV, unsigned char *pucData, uint32_t uiDataLength,
               unsigned char *pucEncData, uint32_t *puiEncDataLength)
{
    (void)hSessionHandle;
    return stub_crypt(1, hKeyHandle, uiAlgID, pucIV, pucData, uiDataLength,
                      pucEncData, puiEncDataLength);
}

RV SDF_Decrypt(void *hSessionHandle, void *hKeyHandle, uint32_t uiAlgID,
               unsigned char *pucIV, unsigned char *pucEncData, uint32_t uiEncDataLength,
               unsigned char *pucData, uint32_t *puiDataLength)
{
    (void)hSessionHandle;
    return stub_crypt(0, hKeyHandle, uiAlgID, pucIV, pucEncData, uiEncDataLength,
                      pucData, puiDataLength);
}

/* ---------- 用户管理 ---------- */

RV SD_HostEnumUkey(void *hDeviceHandle, UKEYLIST *pUkeyList, uint32_t *pulSize)
{
    static const char *serials[4] = {"UKADMIN01", "UKADMIN02", "UKADMIN03", "UKOPER01"};
    int i;
    (void)hDeviceHandle;
    if (pUkeyList == NULL || pulSize == NULL)
        return SDR_INARGERR;
    memset(pUkeyList, 0, sizeof(*pUkeyList));
    for (i = 0; i < 4; i++) {
        strncpy((char *)pUkeyList->UkeyState[i].UkeySerial, serials[i], 31);
        pUkeyList->UkeyState[i].UkeyFlag = (unsigned char)(i + 1);
        snprintf((char *)pUkeyList->UkeyState[i].UkeypName,
                 sizeof(pUkeyList->UkeyState[i].UkeypName), "UKEY%d", i + 1);
    }
    *pulSize = 4;
    return SDR_OK;
}

RV SD_HostUserAdd(void *hDeviceHandle, unsigned char *UkeySerial, unsigned char *pucPassword,
                  uint32_t uiPasswordLen, uint32_t uiIndex, int *piUserNum)
{
    stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
    (void)UkeySerial;
    if (d == NULL || pucPassword == NULL || piUserNum == NULL)
        return SDR_INARGERR;
    if (d->state != 1)
        return SDR_STATEERR;
    if (!pin_ok(pucPassword, uiPasswordLen) || uiIndex > 9)
        return SDR_INARGERR;
    d->users++;
    if (d->users >= 3)
        d->state = 2;
    *piUserNum = d->users;
    return SDR_OK;
}

RV SD_HostUserLogin(void *hDeviceHandle, uint32_t usertype, unsigned char *UkeySerial,
                    unsigned char *pucPassword, uint32_t uiPasswordLen, uint32_t *uiIndex,
                    uint32_t *alreadyloginnum)
{
    stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
    if (d == NULL || pucPassword == NULL || uiIndex == NULL || alreadyloginnum == NULL)
        return SDR_INARGERR;
    if (!pin_ok(pucPassword, uiPasswordLen))
        return SDR_USERAUTH;
    if (usertype == 1) {
        int idx = admin_index(UkeySerial);
        int i;
        if (d->state != 2)
            return SDR_STATEERR;
        if (idx < 0)
            return SDR_USERAUTH;
        if (d->logged_admins >= 2)
            return SDR_STATEERR;
        for (i = 0; i < d->logged_admins; i++) {
            if (strcmp((const char *)d->logged_serial[i], (const char *)UkeySerial) == 0)
                return SDR_INARGERR;
        }
        memcpy(d->logged_serial[d->logged_admins], UkeySerial, 32);
        d->logged_admins++;
        d->logged_role = 1;
        *uiIndex = (uint32_t)idx;
        *alreadyloginnum = (uint32_t)d->logged_admins;
        if (d->logged_admins == 2)
            d->state = 4;
        return SDR_OK;
    }
    if (usertype == 2) {
        if (d->state != 2)
            return SDR_STATEERR;
        if (UkeySerial == NULL || strcmp((const char *)UkeySerial, "UKOPER01") != 0)
            return SDR_USERAUTH;
        d->logged_role = 2;
        d->logged_admins = 0;
        d->state = 3;
        *uiIndex = 3;
        *alreadyloginnum = 0;
        return SDR_OK;
    }
    return SDR_INARGERR;
}

RV SD_HostUserLogout(void *hDeviceHandle)
{
    stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
    if (d == NULL)
        return SDR_INARGERR;
    if (d->state != 3 && d->state != 4)
        return SDR_STATEERR;
    d->logged_admins = 0;
    d->logged_role = 0;
    d->state = 2;
    return SDR_OK;
}

RV SD_GetDevLogInStatus(void *hDeviceHandle, unsigned char *pDevLogInStu)
{
    stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
    if (d == NULL || pDevLogInStu == NULL)
        return SDR_INARGERR;
    *pDevLogInStu = (unsigned char)d->state;
    return SDR_OK;
}

RV SD_GetDevAllStatus(void *hDeviceHandle, DEVICEALLSTATUS *pstDevAllStatus)
{
    stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
    if (d == NULL || pstDevAllStatus == NULL)
        return SDR_INARGERR;
    memset(pstDevAllStatus, 0, sizeof(*pstDevAllStatus));
    pstDevAllStatus->VisitState = 1;
    pstDevAllStatus->LogInStatus = (unsigned char)d->state;
    pstDevAllStatus->AdminLogInNum = (unsigned char)d->logged_admins;
    pstDevAllStatus->AdminCreateNum = 3;
    pstDevAllStatus->OperCreateNum = 1;
    return SDR_OK;
}

RV SD_GenerateDeviceKey(void *hDeviceHandle, unsigned char *pucPassword, uint32_t uiPasswordLen)
{
    stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
    if (d == NULL || pucPassword == NULL)
        return SDR_INARGERR;
    if (d->state != 0)
        return SDR_STATEERR;
    if (uiPasswordLen < 8 || uiPasswordLen > 16)
        return SDR_INARGERR;
    d->state = 1;
    return SDR_OK;
}

/* ---------- 密钥管理 ---------- */

RV SD_GenerateKEK(void *hDeviceHandle, uint32_t uiKeyIndex, uint32_t uiKeyBits)
{
    stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
    if (d == NULL)
        return SDR_INARGERR;
    if (d->state != 4 && d->state != 5)
        return SDR_STATEERR;
    if (uiKeyIndex < 1 || uiKeyIndex > 512)
        return SDR_INDEX_ERROR;
    if (uiKeyBits != 128 && uiKeyBits != 256)
        return SDR_INARGERR;
    if (!d->kek_present[uiKeyIndex])
        d->kek_count++;
    d->kek_present[uiKeyIndex] = 1;
    d->kek_bits[uiKeyIndex] = uiKeyBits;
    return SDR_OK;
}

RV SD_DeleteKEK(void *hDeviceHandle, uint32_t uiKeyIndex)
{
    stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
    if (d == NULL)
        return SDR_INARGERR;
    if (d->state != 4 && d->state != 5)
        return SDR_STATEERR;
    if (uiKeyIndex < 1 || uiKeyIndex > 512)
        return SDR_INDEX_ERROR;
    if (!d->kek_present[uiKeyIndex])
        return SDR_KEYNOTEXIST;
    d->kek_present[uiKeyIndex] = 0;
    d->kek_bits[uiKeyIndex] = 0;
    d->kek_count--;
    return SDR_OK;
}

RV SD_GetKeyStatus(void *hDeviceHandle, uint32_t keytype, unsigned char *keydata)
{
    size_t len;
    size_t i;
    (void)hDeviceHandle;
    if (keydata == NULL)
        return SDR_INARGERR;
    switch (keytype) {
    case 1: len = 4096; break;
    case 2: len = 512; break;
    case 3: len = 1024; break;
    case 4: len = 512; break;
    case 5: len = 256; break;
    default: return SDR_KEYTYPEERR;
    }
    memset(keydata, 0, len);
    if (keytype == 2) {
        stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
        if (d != NULL) {
            for (i = 1; i <= 512; i++) {
                if (d->kek_present[i])
                    keydata[i - 1] = (unsigned char)(d->kek_bits[i] / 64); /* N: N*8 字节 */
            }
        }
    } else {
        for (i = 0; i < len; i++)
            keydata[i] = (unsigned char)(keytype + (i & 0x0f));
    }
    return SDR_OK;
}

RV SD_GetKeyNum(void *hDeviceHandle, KEYNUM *pstKeyNum)
{
    stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
    if (d == NULL || pstKeyNum == NULL)
        return SDR_INARGERR;
    memset(pstKeyNum, 0, sizeof(*pstKeyNum));
    pstKeyNum->KEKNum = (short int)d->kek_count;
    return SDR_OK;
}

RV SD_BackupKeyData(void *hDeviceHandle, unsigned char *pucBackData, uint32_t *puiBackDataLen)
{
    stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
    uint32_t i;
    if (d == NULL || pucBackData == NULL || puiBackDataLen == NULL)
        return SDR_INARGERR;
    if (d->state != 4 && d->state != 5)
        return SDR_STATEERR;
    if (*puiBackDataLen < STUB_BACKUP_LEN)
        return SDR_NOBUFFER;
    pucBackData[0] = 'S';
    pucBackData[1] = 'D';
    pucBackData[2] = 'B';
    pucBackData[3] = 'K';
    for (i = 4; i < STUB_BACKUP_LEN; i++)
        pucBackData[i] = (unsigned char)((i * 7u + 3u) & 0xffu);
    *puiBackDataLen = STUB_BACKUP_LEN;
    return SDR_OK;
}

RV SD_RecoveryKeyData(void *hDeviceHandle, unsigned char *pucBackData, uint32_t uiBackDataLen)
{
    stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
    if (d == NULL || pucBackData == NULL)
        return SDR_INARGERR;
    if (d->state != 4 && d->state != 5)
        return SDR_STATEERR;
    if (d->kek_count != 0)
        return SDR_STATEERR;
    if (uiBackDataLen != STUB_BACKUP_LEN || pucBackData[0] != 'S' ||
        pucBackData[1] != 'D' || pucBackData[2] != 'B' || pucBackData[3] != 'K')
        return SDR_ENCDATAERR;
    d->kek_present[1] = 1;
    d->kek_bits[1] = 128;
    d->kek_count = 1;
    return SDR_OK;
}

/* ---------- 恢复授权 ---------- */

RV SD_HostAdministratorRecoverAuthorize(void *hDeviceHandle, unsigned char *UkeySerial,
                                        unsigned char *pucPassword, uint32_t uiPasswordLen,
                                        uint32_t *uiAdminNum)
{
    stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
    int idx;
    if (d == NULL || UkeySerial == NULL || pucPassword == NULL || uiAdminNum == NULL)
        return SDR_INARGERR;
    if (d->state != 1 && d->state != 4)
        return SDR_STATEERR;
    if (!pin_ok(pucPassword, uiPasswordLen))
        return SDR_USERAUTH;
    idx = admin_index(UkeySerial);
    if (idx < 0)
        return SDR_USERAUTH;
    if (d->auth_count >= 2)
        return SDR_STATEERR;
    if (d->auth_count > 0 &&
        strcmp((const char *)d->auth_serial[0], (const char *)UkeySerial) == 0)
        return SDR_INARGERR;
    memcpy(d->auth_serial[d->auth_count], UkeySerial, 32);
    d->auth_count++;
    *uiAdminNum = (uint32_t)d->auth_count;
    return SDR_OK;
}

RV SD_HostAdministratorRecoverAuthorizeCancel(void *hDeviceHandle)
{
    stub_dev_t *d = (stub_dev_t *)hDeviceHandle;
    if (d == NULL)
        return SDR_INARGERR;
    d->auth_count = 0;
    memset(d->auth_serial, 0, sizeof(d->auth_serial));
    return SDR_OK;
}

/* ---------- HMAC ---------- */

#ifndef SHUDUN_STUB_OMIT_HMAC
RV SDF_HMACInit(void *hSessionHandle, void *hKeyHandle, uint32_t uiAlgID)
{
    (void)hSessionHandle;
    if (hKeyHandle == NULL)
        return SDR_INARGERR;
    if (uiAlgID != 0x00100001u)
        return SDR_ALGNOTSUPPORT;
    g_hmac_acc = fnv1a(2166136261u, (const unsigned char *)&hKeyHandle, (uint32_t)sizeof(hKeyHandle));
    g_hmac_len = 0;
    g_hmac_active = 1;
    return SDR_OK;
}

RV SDF_HMACUpdate(void *hSessionHandle, unsigned char *pucData, uint32_t uiDataLength)
{
    (void)hSessionHandle;
    if (!g_hmac_active)
        return SDR_STEPERR;
    if (pucData == NULL || uiDataLength == 0 || uiDataLength > 16u * 1024u)
        return SDR_INARGERR;
    g_hmac_acc = fnv1a(g_hmac_acc, pucData, uiDataLength);
    g_hmac_len += uiDataLength;
    return SDR_OK;
}

RV SDF_HMACFinal(void *hSessionHandle, unsigned char *pucMAC, uint32_t *puiMACLength)
{
    uint32_t x;
    uint32_t i;
    (void)hSessionHandle;
    if (!g_hmac_active || pucMAC == NULL || puiMACLength == NULL || *puiMACLength < 32)
        return SDR_STEPERR;
    x = g_hmac_acc ^ (g_hmac_len * 2654435761u);
    for (i = 0; i < 32; i++)
        pucMAC[i] = (unsigned char)(((x >> (8u * (i & 3u))) ^ (i * 31u + 7u)) & 0xffu);
    *puiMACLength = 32;
    g_hmac_active = 0;
    return SDR_OK;
}
#endif

/* ---------- 标准 CBC-MAC(gosdf.Key.CBCMAC 路径) ---------- */

RV SDF_CalculateMAC(void *hSessionHandle, void *hKeyHandle, uint32_t uiAlgID,
                    unsigned char *pucIV, unsigned char *pucData, uint32_t uiDataLength,
                    unsigned char *pucMAC, uint32_t *puiMACLength)
{
    uint32_t acc;
    uint32_t i;
    (void)hSessionHandle;
    (void)hKeyHandle;
    (void)uiAlgID;
    (void)pucIV;
    if (pucMAC == NULL || puiMACLength == NULL || *puiMACLength < 16)
        return SDR_OUTARGERR;
    acc = fnv1a(2166136261u, pucData, uiDataLength);
    for (i = 0; i < 16; i++)
        pucMAC[i] = (unsigned char)(((acc >> (8u * (i & 3u))) ^ (i * 17u + 5u)) & 0xffu);
    *puiMACLength = 16;
    return SDR_OK;
}
