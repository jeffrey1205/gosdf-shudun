package shudun

import "github.com/jeffrey1205/gosdf"

// 数盾厂商扩展 AES 算法标识(sdcrypto.h;GM/T 0006 未定义 AES,属厂商自实现)。
// 厂商库未启用 AES192;AES128/AES256 支持 ECB/CBC 两种模式。
const (
	AlgAES128ECB gosdf.ALGID = 0x00004001
	AlgAES128CBC gosdf.ALGID = 0x00004002
	AlgAES256ECB gosdf.ALGID = 0x00010001
	AlgAES256CBC gosdf.ALGID = 0x00010002
)

const aesBlockSize = 16

func isVendorAES(alg gosdf.ALGID) bool {
	switch alg {
	case AlgAES128ECB, AlgAES128CBC, AlgAES256ECB, AlgAES256CBC:
		return true
	}
	return false
}

// aesIV 校验并复制 IV:iv==nil 视为 16 字节全零块;始终返回独立缓冲,
// 避免设备按 pucIV[in|out] 写回链值时改写入参或破坏复用.
func aesIV(iv []byte, op string) ([]byte, error) {
	if iv == nil {
		return make([]byte, aesBlockSize), nil
	}
	if len(iv) != aesBlockSize {
		return nil, argErr(op)
	}
	return append([]byte(nil), iv...), nil
}

// EncryptAES 使用厂商 AES 算法加密(ECB/CBC,不填充;数据长度须为 16 的倍数).
// alg 仅接受 AlgAES128ECB/AlgAES128CBC/AlgAES256ECB/AlgAES256CBC;
// iv==nil 视为 16 字节全零块,且不会改写调用方 IV 缓冲.
func (s *Session) EncryptAES(key *gosdf.Key, alg gosdf.ALGID, iv, plaintext []byte) ([]byte, error) {
	return s.cryptAES(true, key, alg, iv, plaintext)
}

// DecryptAES 使用厂商 AES 算法解密(ECB/CBC,不填充;数据长度须为 16 的倍数).
// 参数与 IV 语义同 EncryptAES.
func (s *Session) DecryptAES(key *gosdf.Key, alg gosdf.ALGID, iv, ciphertext []byte) ([]byte, error) {
	return s.cryptAES(false, key, alg, iv, ciphertext)
}

func (s *Session) cryptAES(encrypt bool, key *gosdf.Key, alg gosdf.ALGID, iv, data []byte) ([]byte, error) {
	op := "SDF_Encrypt"
	if !encrypt {
		op = "SDF_Decrypt"
	}
	if s == nil || s.gs == nil || key == nil {
		return nil, argErr(op)
	}
	if s.d == nil {
		return nil, rvErr(op, gosdf.SDR_NOTSUPPORT)
	}
	if !isVendorAES(alg) {
		return nil, rvErr(op, gosdf.SDR_ALGNOTSUPPORT)
	}
	ivb, err := aesIV(iv, op)
	if err != nil {
		return nil, err
	}
	if len(data)%aesBlockSize != 0 {
		return nil, argErr(op)
	}
	// SDF_Encrypt/SDF_Decrypt 是标准符号,由 gosdf 绑定;gosdf 的 Encrypt/Decrypt
	// 不识别厂商 AES 算法标识,这里通过 gosdf.Device.Symbol 取原始入口自行桥接.
	fn, err := s.d.g.Symbol(op)
	if err != nil {
		return nil, wrapErr(op, err)
	}
	sh, err := s.gs.NativeHandle()
	if err != nil {
		return nil, wrapErr(op, err)
	}
	kh, err := key.NativeHandle()
	if err != nil {
		return nil, wrapErr(op, err)
	}
	if len(data) == 0 {
		return []byte{}, nil
	}
	out := make([]byte, len(data))
	var n int
	var rv gosdf.RV
	if encrypt {
		n, rv = nativeEncrypt(fn, sh, kh, alg, ivb, data, out)
	} else {
		n, rv = nativeDecrypt(fn, sh, kh, alg, ivb, data, out)
	}
	if rv != gosdf.SDR_OK {
		return nil, rvErr(op, rv)
	}
	if n != len(out) {
		return nil, rvErr(op, gosdf.SDR_OUTARGERR)
	}
	return out[:n], nil
}

// GenerateKeyWithKEK 封装底层 gosdf.Session.GenerateKeyWithKEK;
// alg 可传 AlgAES128ECB/AlgAES256ECB 等厂商扩展算法标识(KEK 位长须与之匹配).
func (s *Session) GenerateKeyWithKEK(kekIndex, keyBits uint32, alg gosdf.ALGID) ([]byte, *gosdf.Key, error) {
	const op = "SDF_GenerateKeyWithKEK"
	if s == nil || s.gs == nil {
		return nil, nil, argErr(op)
	}
	return s.gs.GenerateKeyWithKEK(kekIndex, keyBits, alg)
}

// ImportKeyWithKEK 封装底层 gosdf.Session.ImportKeyWithKEK,支持厂商扩展 AES 算法标识.
func (s *Session) ImportKeyWithKEK(kekIndex uint32, alg gosdf.ALGID, wrapped []byte) (*gosdf.Key, error) {
	const op = "SDF_ImportKeyWithKEK"
	if s == nil || s.gs == nil {
		return nil, argErr(op)
	}
	return s.gs.ImportKeyWithKEK(kekIndex, alg, wrapped)
}
