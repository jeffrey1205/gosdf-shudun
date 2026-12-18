#ifndef GOSDF_SHUDUN_SHIM_H
#define GOSDF_SHUDUN_SHIM_H

#include <stdint.h>

#include "abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 每个桥接函数接收 dlsym 得到的原始函数指针 fn 与类型化参数,
 * 按目标设备扩展接口的真实原型调用;构建期不链接厂商动态库。 */

uint32_t shudun_host_enum_ukey(void *fn, void *dev, UKEYLIST *list, uint32_t *count);
uint32_t shudun_host_user_add(void *fn, void *dev, const unsigned char *serial,
                              const unsigned char *pwd, uint32_t pwd_len,
                              uint32_t index, int *user_num);
uint32_t shudun_host_user_login(void *fn, void *dev, uint32_t user_type,
                                const unsigned char *serial, const unsigned char *pwd,
                                uint32_t pwd_len, uint32_t *index, uint32_t *admin_num);
uint32_t shudun_host_user_logout(void *fn, void *dev);
uint32_t shudun_dev_login_status(void *fn, void *dev, unsigned char *status);
uint32_t shudun_dev_all_status(void *fn, void *dev, DEVICEALLSTATUS *status);
uint32_t shudun_generate_device_key(void *fn, void *dev, const unsigned char *pwd,
                                    uint32_t pwd_len);
uint32_t shudun_generate_kek(void *fn, void *dev, uint32_t index, uint32_t bits);
uint32_t shudun_delete_kek(void *fn, void *dev, uint32_t index);
uint32_t shudun_get_key_status(void *fn, void *dev, uint32_t key_type, unsigned char *data);
uint32_t shudun_get_key_num(void *fn, void *dev, KEYNUM *num);
uint32_t shudun_backup_key_data(void *fn, void *dev, unsigned char *buf, uint32_t *len);
uint32_t shudun_recovery_key_data(void *fn, void *dev, const unsigned char *buf, uint32_t len);
uint32_t shudun_recover_authorize(void *fn, void *dev, const unsigned char *serial,
                                  const unsigned char *pwd, uint32_t pwd_len,
                                  uint32_t *admin_num);
uint32_t shudun_recover_authorize_cancel(void *fn, void *dev);
uint32_t shudun_hmac_init(void *fn, void *session, void *key, uint32_t alg);
uint32_t shudun_hmac_update(void *fn, void *session, const unsigned char *data, uint32_t len);
uint32_t shudun_hmac_final(void *fn, void *session, unsigned char *mac, uint32_t *len);
uint32_t shudun_delete_user_key_pair(void *fn, void *dev, uint32_t index, uint32_t key_type);
uint32_t shudun_destroy_inkey(void *fn, void *dev, uint32_t index);
uint32_t shudun_encrypt(void *fn, void *session, void *key, uint32_t alg,
                        unsigned char *iv, const unsigned char *data, uint32_t data_len,
                        unsigned char *out, uint32_t *out_len);
uint32_t shudun_decrypt(void *fn, void *session, void *key, uint32_t alg,
                        unsigned char *iv, const unsigned char *data, uint32_t data_len,
                        unsigned char *out, uint32_t *out_len);

#ifdef __cplusplus
}
#endif

#endif
