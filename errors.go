package shudun

import (
	"fmt"

	"github.com/jeffrey1205/gosdf"
)

// 厂商在标准错误码(SDR_BASE+0x01~0x1F)之外扩展的错误码,
// 取自数盾 sdcrypto.h.与 gosdf.RV 兼容,可直接 errors.Is 判断.
const (
	SDR_PRKRELEASERERR gosdf.RV = gosdf.SDR_BASE + 0x00000020
	SDR_DATALENERR     gosdf.RV = gosdf.SDR_BASE + 0x00000021
	SDR_WORKSTATERR    gosdf.RV = gosdf.SDR_BASE + 0x00000022
	SDR_UKEYERR        gosdf.RV = gosdf.SDR_BASE + 0x00000023
	SDR_GENKEYERR      gosdf.RV = gosdf.SDR_BASE + 0x00000024
	SDR_STATEERR       gosdf.RV = gosdf.SDR_BASE + 0x00000025
	SDR_RETRYERR       gosdf.RV = gosdf.SDR_BASE + 0x00000026
	SDR_DEVICE_BUSY    gosdf.RV = gosdf.SDR_BASE + 0x00000027
	SDR_USERAUTH       gosdf.RV = gosdf.SDR_BASE + 0x00000028
	SDR_USERMANG       gosdf.RV = gosdf.SDR_BASE + 0x00000029
	SDR_MALLOCERR      gosdf.RV = gosdf.SDR_BASE + 0x0000002A
	SDR_BACKDATA       gosdf.RV = gosdf.SDR_BASE + 0x0000002B
	SDR_BACKSTATUS     gosdf.RV = gosdf.SDR_BASE + 0x0000002C
	SDR_DEVICEERR      gosdf.RV = gosdf.SDR_BASE + 0x0000002D
	SDR_CREATEFILEERR  gosdf.RV = gosdf.SDR_BASE + 0x0000002E
	SDR_PRIVATEERR     gosdf.RV = gosdf.SDR_BASE + 0x0000002F
	SDR_LENGTH_ERROR   gosdf.RV = gosdf.SDR_BASE + 0x00000030
	SDR_INDEX_ERROR    gosdf.RV = gosdf.SDR_BASE + 0x00000031
	SDR_KEYLENGTHERROR gosdf.RV = gosdf.SDR_BASE + 0x00000032
	SDR_SELFCHECK      gosdf.RV = gosdf.SDR_BASE + 0x00000033
	// MCU 错误码
	SDR_MCUGENKEYERR gosdf.RV = gosdf.SDR_BASE + 0x00000050
	SDR_MCUSTATEERR  gosdf.RV = gosdf.SDR_BASE + 0x00000051
	SDR_MCULOGIN     gosdf.RV = gosdf.SDR_BASE + 0x00000052
	SDR_MCUCHECK     gosdf.RV = gosdf.SDR_BASE + 0x00000053
)

// rvErr 包装设备返回码;errors.Is(err, gosdf.SDR_XXX / shudun.SDR_XXX) 可判定.
func rvErr(op string, rv gosdf.RV) error {
	return fmt.Errorf("gosdf-shudun: %s: %w", op, rv)
}

func argErr(op string) error {
	return rvErr(op, gosdf.SDR_INARGERR)
}

// wrapErr 保留原错误链并补充当前 SDF 操作名.
func wrapErr(op string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("gosdf-shudun: %s: %w", op, err)
}
