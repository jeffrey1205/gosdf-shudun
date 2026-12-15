package shudun

import "github.com/jeffrey1205/gosdf"

// AlgHMACSM3 数盾厂商 HMAC 算法标识(SGD_HMAC_SM3 = 0x00100001,见 sdcrypto.h).
// 注意:与 gosdf 的 SGD_SM3_HMAC(0x00000008) 不同,厂商要求原样下发该值,
// 不能用 gosdf.Key.HMAC/NewHMAC(它们会校验 0x08/0x10 并映射为杂凑标识 0x01/0x04).
const AlgHMACSM3 uint32 = 0x00100001

// hmacUpdateChunk 单次 SDF_HMACUpdate 数据上限(厂商 PDF 3.7.12:1~16KiB).
const hmacUpdateChunk = 16 * 1024

// Session 包装 gosdf.Session,补充厂商私有 HMAC 会话接口.
// 与 gosdf 一致不保证并发安全;同一 Session 上不要交叉执行多个多步运算.
type Session struct {
	d  *Device
	gs *gosdf.Session
}

// NewSession 在设备上打开会话.
func (d *Device) NewSession() (*Session, error) {
	const op = "SDF_OpenSession"
	if d == nil || d.closed || d.g == nil {
		return nil, rvErr(op, gosdf.SDR_NOTSUPPORT)
	}
	gs, err := d.g.NewSession()
	if err != nil {
		return nil, err
	}
	return &Session{d: d, gs: gs}, nil
}

// Close 关闭会话(幂等).
func (s *Session) Close() error {
	if s == nil || s.gs == nil {
		return nil
	}
	return s.gs.Close()
}

// Gosdf 返回底层 gosdf.Session,用于标准 SDF 操作(导入 KEK 保护的会话密钥等).
func (s *Session) Gosdf() *gosdf.Session {
	if s == nil {
		return nil
	}
	return s.gs
}

// HMACer 厂商 HMAC 多步运算句柄(SDF_HMACInit/Update/Final).
// Final 成功后再调用 Update/Final 返回 SDR_STEPERR.
type HMACer struct {
	s    *Session
	done bool
}

// NewHMAC 初始化带密钥杂凑(HMAC);alg 通常传 AlgHMACSM3(0x00100001).
// key 由 gosdf 的 ImportKey/ImportKeyWithKEK/GenerateKeyWithKEK 创建;
// key 已销毁返回包装 SDR_KEYNOTEXIST 的错误,符号缺失/会话关闭返回 SDR_NOTSUPPORT.
func (s *Session) NewHMAC(key *gosdf.Key, alg uint32) (*HMACer, error) {
	const op = "SDF_HMACInit"
	if s == nil || s.gs == nil || key == nil {
		return nil, argErr(op)
	}
	if s.d == nil {
		return nil, rvErr(op, gosdf.SDR_NOTSUPPORT)
	}
	fn, err := s.d.symbol(op)
	if err != nil {
		return nil, err
	}
	sh, err := s.gs.NativeHandle()
	if err != nil {
		return nil, wrapErr(op, err)
	}
	kh, err := key.NativeHandle()
	if err != nil {
		return nil, wrapErr(op, err)
	}
	if rv := nativeHMACInit(fn, sh, kh, alg); rv != 0 {
		return nil, rvErr(op, rv)
	}
	return &HMACer{s: s}, nil
}

// Update 追加参与 HMAC 的数据;超过 16KiB 自动按 16KiB 分块下发;空分片跳过.
func (h *HMACer) Update(data []byte) error {
	const op = "SDF_HMACUpdate"
	if h == nil || h.s == nil || h.s.gs == nil || h.s.d == nil {
		return rvErr(op, gosdf.SDR_NOTSUPPORT)
	}
	if h.done {
		return rvErr(op, gosdf.SDR_STEPERR)
	}
	if len(data) == 0 {
		return nil
	}
	fn, err := h.s.d.symbol(op)
	if err != nil {
		return err
	}
	sh, err := h.s.gs.NativeHandle()
	if err != nil {
		return wrapErr(op, err)
	}
	for len(data) > 0 {
		n := len(data)
		if n > hmacUpdateChunk {
			n = hmacUpdateChunk
		}
		if rv := nativeHMACUpdate(fn, sh, data[:n]); rv != 0 {
			return rvErr(op, rv)
		}
		data = data[n:]
	}
	return nil
}

// Final 结束 HMAC 并返回 MAC(64 字节缓冲按设备返回长度截取,SM3 预期 32 字节).
func (h *HMACer) Final() ([]byte, error) {
	const op = "SDF_HMACFinal"
	if h == nil || h.s == nil || h.s.gs == nil || h.s.d == nil {
		return nil, rvErr(op, gosdf.SDR_NOTSUPPORT)
	}
	if h.done {
		return nil, rvErr(op, gosdf.SDR_STEPERR)
	}
	fn, err := h.s.d.symbol(op)
	if err != nil {
		return nil, err
	}
	sh, err := h.s.gs.NativeHandle()
	if err != nil {
		return nil, wrapErr(op, err)
	}
	out, rv := nativeHMACFinal(fn, sh)
	if rv != 0 {
		return nil, rvErr(op, rv)
	}
	h.done = true
	return out, nil
}

// HMAC 一步式带密钥杂凑(NewHMAC + Update + Final).
func (s *Session) HMAC(key *gosdf.Key, alg uint32, data []byte) ([]byte, error) {
	h, err := s.NewHMAC(key, alg)
	if err != nil {
		return nil, err
	}
	if err := h.Update(data); err != nil {
		return nil, err
	}
	return h.Final()
}
