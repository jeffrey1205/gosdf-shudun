package shudun

import (
	"fmt"

	"github.com/jeffrey1205/gosdf"
)

// RecoverAuthorize 管理员恢复授权单次调用:使用一个管理员 Ukey 序列号+口令,
// 返回累计已授权管理员数;异卡恢复需用两个不同管理员各调用一次(共 2).
// 要求初装态或管理态(工具实测允许两者,接口文档写初装态).
func (d *Device) RecoverAuthorize(serial string, pwd []byte) (uint32, error) {
	const op = "SD_HostAdministratorRecoverAuthorize"
	if err := validatePIN(pwd, op); err != nil {
		return 0, err
	}
	ser, err := encodeSerial(serial, op)
	if err != nil {
		return 0, err
	}
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return 0, err
	}
	n, rv := nativeRecoverAuthorize(fn, dev, ser, pwd, uint32(len(pwd)))
	if rv != 0 {
		return 0, rvErr(op, rv)
	}
	return n, nil
}

// CompleteRecoverAuthorize 便捷方法:用两个管理员凭据完成恢复授权并校验授权数达到 2.
func (d *Device) CompleteRecoverAuthorize(a, b AdminCredential) error {
	const op = "SD_HostAdministratorRecoverAuthorize"
	if a.Serial != "" && b.Serial != "" && a.Serial == b.Serial {
		return argErr(op)
	}
	if _, err := d.RecoverAuthorize(a.Serial, a.Password); err != nil {
		return err
	}
	n, err := d.RecoverAuthorize(b.Serial, b.Password)
	if err != nil {
		return err
	}
	if n != 2 {
		return fmt.Errorf("gosdf-shudun: %s: authorized admin count=%d, want 2: %w",
			op, n, gosdf.SDR_PARDENY)
	}
	return nil
}

// RecoverAuthorizeCancel 取消管理员恢复授权.
func (d *Device) RecoverAuthorizeCancel() error {
	const op = "SD_HostAdministratorRecoverAuthorizeCancel"
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return err
	}
	if rv := nativeRecoverAuthorizeCancel(fn, dev); rv != 0 {
		return rvErr(op, rv)
	}
	return nil
}
