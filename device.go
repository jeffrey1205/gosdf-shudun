package shudun

import (
	"unsafe"

	"github.com/jeffrey1205/gosdf"
)

// 本模块第一阶段使用的厂商符号(设备句柄侧管理接口 + HMAC 会话/密钥句柄接口).
var allSymbols = []string{
	"SD_HostEnumUkey",
	"SD_HostUserAdd",
	"SD_HostUserLogin",
	"SD_HostUserLogout",
	"SD_GetDevLogInStatus",
	"SD_GetDevAllStatus",
	"SD_GenerateDeviceKey",
	"SD_GenerateKEK",
	"SD_DeleteKEK",
	"SD_GetKeyStatus",
	"SD_GetKeyNum",
	"SD_BackupKeyData",
	"SD_RecoveryKeyData",
	"SD_HostAdministratorRecoverAuthorize",
	"SD_HostAdministratorRecoverAuthorizeCancel",
	"SDF_HMACInit",
	"SDF_HMACUpdate",
	"SDF_HMACFinal",
	"SD_DeleteUserKeyPair",
	"SD_DestroyINKey",
}

// SymbolStatus 单个厂商符号的绑定结果.
type SymbolStatus struct {
	Name    string
	Present bool
}

// Device 目标密码卡设备扩展句柄(包装 gosdf.Device).
// 与 gosdf 一致不保证并发安全,禁止多线程共用.
type Device struct {
	g      *gosdf.Device
	syms   map[string]unsafe.Pointer
	status []SymbolStatus
	closed bool
}

// Open 加载厂商 SDF 动态库并打开设备,同时绑定本模块所需符号.
// 符号缺失不阻止 Open;缺失项可通过 Symbols/MissingSymbols 查看,
// 对应方法返回包装 SDR_NOTSUPPORT 的错误.
func Open(path string) (*Device, error) {
	g, err := gosdf.Open(path)
	if err != nil {
		return nil, err
	}
	d := &Device{
		g:      g,
		syms:   make(map[string]unsafe.Pointer, len(allSymbols)),
		status: make([]SymbolStatus, 0, len(allSymbols)),
	}
	for _, name := range allSymbols {
		p, serr := g.Symbol(name)
		if serr == nil && p != nil {
			d.syms[name] = p
			d.status = append(d.status, SymbolStatus{Name: name, Present: true})
		} else {
			d.status = append(d.status, SymbolStatus{Name: name, Present: false})
		}
	}
	return d, nil
}

// Close 关闭设备并释放动态库(幂等).
func (d *Device) Close() error {
	if d == nil || d.closed {
		return nil
	}
	d.closed = true
	if d.g == nil {
		return nil
	}
	return d.g.Close()
}

// Gosdf 返回底层 gosdf.Device,用于标准 SDF 操作(会话/导入密钥/加解密等).
func (d *Device) Gosdf() *gosdf.Device {
	if d == nil {
		return nil
	}
	return d.g
}

// Symbols 返回全部绑定符号的可用状态(副本).
func (d *Device) Symbols() []SymbolStatus {
	if d == nil || d.status == nil {
		return nil
	}
	out := make([]SymbolStatus, len(d.status))
	copy(out, d.status)
	return out
}

// MissingSymbols 返回缺失的符号名;可用于启动时 fail-fast.
func (d *Device) MissingSymbols() []string {
	if d == nil {
		return nil
	}
	var out []string
	for _, st := range d.status {
		if !st.Present {
			out = append(out, st.Name)
		}
	}
	return out
}

// symbol 返回指定符号原始函数指针;设备已关闭或符号缺失返回 SDR_NOTSUPPORT.
func (d *Device) symbol(op string) (unsafe.Pointer, error) {
	if d == nil || d.closed || d.g == nil || d.syms == nil {
		return nil, rvErr(op, gosdf.SDR_NOTSUPPORT)
	}
	fn := d.syms[op]
	if fn == nil {
		return nil, rvErr(op, gosdf.SDR_NOTSUPPORT)
	}
	return fn, nil
}

// devAndFn 取设备句柄与符号函数指针;op 即厂商符号名.
func (d *Device) devAndFn(op string) (unsafe.Pointer, unsafe.Pointer, error) {
	fn, err := d.symbol(op)
	if err != nil {
		return nil, nil, err
	}
	h, err := d.g.NativeHandle()
	if err != nil {
		return nil, nil, wrapErr(op, err)
	}
	return h, fn, nil
}
