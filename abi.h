#ifndef GOSDF_SHUDUN_ABI_H
#define GOSDF_SHUDUN_ABI_H

#include <stdint.h>

/* 仅复刻本模块用到的数盾 PCI-E 密码卡 SDK(sdcrypto.h)结构体与布局,
 * 与厂商头文件保持 #pragma pack(1) 一致;避免整份再分发厂商头文件。 */

#pragma pack(1)

typedef struct Ukey_State_st {
    unsigned char UkeySerial[32];
    unsigned char UkeyFlag; /* 00 空白;01~03 管理员1~3;04~0a 操作员1~7 */
    unsigned char UkeypName[16];
} UKEYSTATE;

typedef struct Ukey_List_st {
    UKEYSTATE UkeyState[10];
} UKEYLIST;

typedef struct KeyNum_st {
    short int ECCNum;
    short int RSA1024Num;
    short int RSA2048Num;
    short int KEKNum;
    short int INkeyNum;
    short int SessKeyNum;
} KEYNUM;

typedef struct DeviceAllStatus_st {
    unsigned char VisitState;
    unsigned char LogInStatus;
    unsigned char SuperAdminLogInFlag;
    unsigned char AdminLogInNum;
    unsigned char AdminCreateNum;
    unsigned char OperCreateNum;
    unsigned char SuperAdminCreateNum;
} DEVICEALLSTATUS;

#pragma pack()

#endif
