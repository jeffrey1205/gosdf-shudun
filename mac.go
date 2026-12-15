package shudun

import "github.com/jeffrey1205/gosdf"

// MaxCBCMACDataLen 厂商 SDF_CalculateMAC 单次数据上限 16KiB(接口文档 3.4.3).
// 底层 gosdf.Key.CBCMAC 不做长度校验,本包封装在此处判断.
const MaxCBCMACDataLen = 16 * 1024

// CBCMAC 初始 IV 固定全零的 CBC-MAC 薄封装,校验数据长度不超过 16KiB.
// alg 仅支持分组类 MAC 标识(SM1_MAC/SM4_MAC/SM7_MAC,与 gosdf 常量一致).
func CBCMAC(key *gosdf.Key, alg gosdf.ALGID, data []byte) ([]byte, error) {
	const op = "SDF_CalculateMAC"
	if key == nil || len(data) > MaxCBCMACDataLen {
		return nil, argErr(op)
	}
	return key.CBCMAC(alg, data)
}

// CBCMACM3 初始 IV 固定全零的 ISO9797-M3 填充 CBC-MAC 薄封装,
// 校验原始数据长度不超过 16KiB(填充后长度同样由调用方/厂商约定确保).
func CBCMACM3(key *gosdf.Key, alg gosdf.ALGID, data []byte) ([]byte, error) {
	const op = "SDF_CalculateMAC"
	if key == nil || len(data) > MaxCBCMACDataLen {
		return nil, argErr(op)
	}
	return key.CBCMACM3(alg, data)
}
