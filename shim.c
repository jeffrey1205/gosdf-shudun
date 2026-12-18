#include "shim.h"

_Static_assert(sizeof(UKEYSTATE) == 49, "UKEYSTATE layout mismatch");
_Static_assert(sizeof(UKEYLIST) == 490, "UKEYLIST layout mismatch");
_Static_assert(sizeof(KEYNUM) == 12, "KEYNUM layout mismatch");
_Static_assert(sizeof(DEVICEALLSTATUS) == 7, "DEVICEALLSTATUS layout mismatch");

#define SHUDUN_FN(ret, name) typedef ret (*name)

SHUDUN_FN(uint32_t, fn_enum_ukey)(void *, UKEYLIST *, uint32_t *);
SHUDUN_FN(uint32_t, fn_user_add)(void *, unsigned char *, unsigned char *, uint32_t,
                                 uint32_t, int *);
SHUDUN_FN(uint32_t, fn_user_login)(void *, uint32_t, unsigned char *, unsigned char *,
                                   uint32_t, uint32_t *, uint32_t *);
SHUDUN_FN(uint32_t, fn_dev_only)(void *);
SHUDUN_FN(uint32_t, fn_status1)(void *, unsigned char *);
SHUDUN_FN(uint32_t, fn_status_all)(void *, DEVICEALLSTATUS *);
SHUDUN_FN(uint32_t, fn_key2)(void *, unsigned char *, uint32_t);
SHUDUN_FN(uint32_t, fn_kek2)(void *, uint32_t, uint32_t);
SHUDUN_FN(uint32_t, fn_uint1)(void *, uint32_t);
SHUDUN_FN(uint32_t, fn_key_status)(void *, uint32_t, unsigned char *);
SHUDUN_FN(uint32_t, fn_key_num)(void *, KEYNUM *);
SHUDUN_FN(uint32_t, fn_backup)(void *, unsigned char *, uint32_t *);
SHUDUN_FN(uint32_t, fn_recovery)(void *, unsigned char *, uint32_t);
SHUDUN_FN(uint32_t, fn_authorize)(void *, unsigned char *, unsigned char *, uint32_t,
                                  uint32_t *);
SHUDUN_FN(uint32_t, fn_hmac_init)(void *, void *, uint32_t);
SHUDUN_FN(uint32_t, fn_hmac_update)(void *, unsigned char *, uint32_t);
SHUDUN_FN(uint32_t, fn_hmac_final)(void *, unsigned char *, uint32_t *);
SHUDUN_FN(uint32_t, fn_crypt)(void *, void *, uint32_t, unsigned char *,
                              unsigned char *, uint32_t, unsigned char *, uint32_t *);
SHUDUN_FN(uint32_t, fn_delete_user_key_pair)(void *, uint32_t, uint32_t);
SHUDUN_FN(uint32_t, fn_destroy_inkey)(void *, uint32_t);

uint32_t shudun_host_enum_ukey(void *fn, void *dev, UKEYLIST *list, uint32_t *count)
{
    return ((fn_enum_ukey)fn)(dev, list, count);
}

uint32_t shudun_host_user_add(void *fn, void *dev, const unsigned char *serial,
                              const unsigned char *pwd, uint32_t pwd_len,
                              uint32_t index, int *user_num)
{
    return ((fn_user_add)fn)(dev, (unsigned char *)serial, (unsigned char *)pwd,
                             pwd_len, index, user_num);
}

uint32_t shudun_host_user_login(void *fn, void *dev, uint32_t user_type,
                                const unsigned char *serial, const unsigned char *pwd,
                                uint32_t pwd_len, uint32_t *index, uint32_t *admin_num)
{
    return ((fn_user_login)fn)(dev, user_type, (unsigned char *)serial,
                               (unsigned char *)pwd, pwd_len, index, admin_num);
}

uint32_t shudun_host_user_logout(void *fn, void *dev)
{
    return ((fn_dev_only)fn)(dev);
}

uint32_t shudun_dev_login_status(void *fn, void *dev, unsigned char *status)
{
    return ((fn_status1)fn)(dev, status);
}

uint32_t shudun_dev_all_status(void *fn, void *dev, DEVICEALLSTATUS *status)
{
    return ((fn_status_all)fn)(dev, status);
}

uint32_t shudun_generate_device_key(void *fn, void *dev, const unsigned char *pwd,
                                    uint32_t pwd_len)
{
    return ((fn_key2)fn)(dev, (unsigned char *)pwd, pwd_len);
}

uint32_t shudun_generate_kek(void *fn, void *dev, uint32_t index, uint32_t bits)
{
    return ((fn_kek2)fn)(dev, index, bits);
}

uint32_t shudun_delete_kek(void *fn, void *dev, uint32_t index)
{
    return ((fn_uint1)fn)(dev, index);
}

uint32_t shudun_get_key_status(void *fn, void *dev, uint32_t key_type, unsigned char *data)
{
    return ((fn_key_status)fn)(dev, key_type, data);
}

uint32_t shudun_get_key_num(void *fn, void *dev, KEYNUM *num)
{
    return ((fn_key_num)fn)(dev, num);
}

uint32_t shudun_backup_key_data(void *fn, void *dev, unsigned char *buf, uint32_t *len)
{
    return ((fn_backup)fn)(dev, buf, len);
}

uint32_t shudun_recovery_key_data(void *fn, void *dev, const unsigned char *buf, uint32_t len)
{
    return ((fn_recovery)fn)(dev, (unsigned char *)buf, len);
}

uint32_t shudun_recover_authorize(void *fn, void *dev, const unsigned char *serial,
                                  const unsigned char *pwd, uint32_t pwd_len,
                                  uint32_t *admin_num)
{
    return ((fn_authorize)fn)(dev, (unsigned char *)serial, (unsigned char *)pwd,
                              pwd_len, admin_num);
}

uint32_t shudun_recover_authorize_cancel(void *fn, void *dev)
{
    return ((fn_dev_only)fn)(dev);
}

uint32_t shudun_hmac_init(void *fn, void *session, void *key, uint32_t alg)
{
    return ((fn_hmac_init)fn)(session, key, alg);
}

uint32_t shudun_hmac_update(void *fn, void *session, const unsigned char *data, uint32_t len)
{
    return ((fn_hmac_update)fn)(session, (unsigned char *)data, len);
}

uint32_t shudun_hmac_final(void *fn, void *session, unsigned char *mac, uint32_t *len)
{
    return ((fn_hmac_final)fn)(session, mac, len);
}

uint32_t shudun_encrypt(void *fn, void *session, void *key, uint32_t alg,
                        unsigned char *iv, const unsigned char *data, uint32_t data_len,
                        unsigned char *out, uint32_t *out_len)
{
    return ((fn_crypt)fn)(session, key, alg, iv, (unsigned char *)data, data_len, out, out_len);
}

uint32_t shudun_decrypt(void *fn, void *session, void *key, uint32_t alg,
                        unsigned char *iv, const unsigned char *data, uint32_t data_len,
                        unsigned char *out, uint32_t *out_len)
{
    return ((fn_crypt)fn)(session, key, alg, iv, (unsigned char *)data, data_len, out, out_len);
}

uint32_t shudun_delete_user_key_pair(void *fn, void *dev, uint32_t index, uint32_t key_type)
{
    return ((fn_delete_user_key_pair)fn)(dev, index, key_type);
}

uint32_t shudun_destroy_inkey(void *fn, void *dev, uint32_t index)
{
    return ((fn_destroy_inkey)fn)(dev, index);
}
