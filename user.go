package shudun

import (
	"fmt"

	"github.com/jeffrey1205/gosdf"
)

// EnumUkey 枚举主机端 Ukey(序列号、角色标志、名称).
// 多 Ukey 时后续登录/授权接口需传入对应序列号.
func (d *Device) EnumUkey() ([]UkeyInfo, error) {
	const op = "SD_HostEnumUkey"
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return nil, err
	}
	infos, rv := nativeEnumUkey(fn, dev)
	if rv != 0 {
		return nil, rvErr(op, rv)
	}
	return infos, nil
}

// HostUserAdd 创建用户(Ukey 序列号 + 口令 + 索引).
// 索引 0~2 为管理员,3~9 为操作员;前提:卡处于初装态且已生成设备密钥.
// serial 为空表示主机端仅单个 Ukey(传 NULL).
func (d *Device) HostUserAdd(serial string, pwd []byte, index uint32) (int, error) {
	const op = "SD_HostUserAdd"
	if index > 9 {
		return 0, argErr(op)
	}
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
	n, rv := nativeUserAdd(fn, dev, ser, pwd, uint32(len(pwd)), index)
	if rv != 0 {
		return 0, rvErr(op, rv)
	}
	return n, nil
}

// HostUserLogin 用户登录;连续用两个不同管理员各调用一次进入管理态,
// 单个操作员调用一次进入工作态.返回登录用户索引与已登录管理员数.
func (d *Device) HostUserLogin(role Role, serial string, pwd []byte) (uint32, uint32, error) {
	const op = "SD_HostUserLogin"
	if role != RoleAdmin && role != RoleOperator {
		return 0, 0, argErr(op)
	}
	if err := validatePIN(pwd, op); err != nil {
		return 0, 0, err
	}
	ser, err := encodeSerial(serial, op)
	if err != nil {
		return 0, 0, err
	}
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return 0, 0, err
	}
	index, adminNum, rv := nativeUserLogin(fn, dev, uint32(role), ser, pwd, uint32(len(pwd)))
	if rv != 0 {
		return 0, 0, rvErr(op, rv)
	}
	return index, adminNum, nil
}

// LoginManagement 便捷方法:依次用两个管理员凭据登录进入管理态,
// 并校验返回的已登录管理员数达到 2.
func (d *Device) LoginManagement(a, b AdminCredential) error {
	const op = "SD_HostUserLogin"
	if a.Serial != "" && b.Serial != "" && a.Serial == b.Serial {
		return argErr(op)
	}
	if _, _, err := d.HostUserLogin(RoleAdmin, a.Serial, a.Password); err != nil {
		return err
	}
	_, n, err := d.HostUserLogin(RoleAdmin, b.Serial, b.Password)
	if err != nil {
		return err
	}
	if n != 2 {
		return fmt.Errorf("gosdf-shudun: %s: admin login count=%d, want 2: %w",
			op, n, gosdf.SDR_PARDENY)
	}
	return nil
}

// HostUserLogout 用户登出(管理态/工作态返回就绪态).
func (d *Device) HostUserLogout() error {
	const op = "SD_HostUserLogout"
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return err
	}
	if rv := nativeUserLogout(fn, dev); rv != 0 {
		return rvErr(op, rv)
	}
	return nil
}

// DevLogInStatus 查询当前设备状态(0 出厂态~6 结束).
func (d *Device) DevLogInStatus() (DevStatus, error) {
	const op = "SD_GetDevLogInStatus"
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return 0, err
	}
	st, rv := nativeDevLoginStatus(fn, dev)
	if rv != 0 {
		return 0, rvErr(op, rv)
	}
	return DevStatus(st), nil
}

// DevAllStatus 查询设备全部状态(访问态、登录态、管理员/操作员数量等).
func (d *Device) DevAllStatus() (DeviceAllStatus, error) {
	const op = "SD_GetDevAllStatus"
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return DeviceAllStatus{}, err
	}
	st, rv := nativeDevAllStatus(fn, dev)
	if rv != 0 {
		return DeviceAllStatus{}, rvErr(op, rv)
	}
	return st, nil
}

// GenerateDeviceKey 生成设备密钥(密码卡从出厂态进入初装态).
func (d *Device) GenerateDeviceKey(pwd []byte) error {
	const op = "SD_GenerateDeviceKey"
	if err := validatePIN(pwd, op); err != nil {
		return err
	}
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return err
	}
	if rv := nativeGenerateDeviceKey(fn, dev, pwd); rv != 0 {
		return rvErr(op, rv)
	}
	return nil
}
