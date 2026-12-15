package shudun

import "strings"

const (
	pinMinLen = 8
	pinMaxLen = 16
	// serial 无长度参数,按 NUL 结尾 C 串传入;UKEYSTATE.UkeySerial[32] 最多 31+1 字节.
	serialMaxLen = 31
)

// validatePIN 校验口令长度(厂商头文件/手册:8~16 字节).
func validatePIN(pwd []byte, op string) error {
	if len(pwd) < pinMinLen || len(pwd) > pinMaxLen {
		return argErr(op)
	}
	return nil
}

// encodeSerial 将可选 Ukey 序列号编码为 NUL 结尾字节串;
// 空串返回 nil(传 NULL,表示单 Ukey/单卡);禁止超长或内嵌 NUL.
func encodeSerial(serial string, op string) ([]byte, error) {
	if serial == "" {
		return nil, nil
	}
	if len(serial) > serialMaxLen || strings.IndexByte(serial, 0) >= 0 {
		return nil, argErr(op)
	}
	b := make([]byte, len(serial)+1)
	copy(b, serial)
	return b, nil
}
