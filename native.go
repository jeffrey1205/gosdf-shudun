package shudun

/*
#cgo CFLAGS: -I${SRCDIR}
#include <stdlib.h>
#include "abi.h"
#include "shim.h"
*/
import "C"

import (
	"bytes"
	"unsafe"

	"github.com/jeffrey1205/gosdf"
)

var zeroByte [1]byte

func bytePtr(p []byte) *C.uchar {
	if len(p) == 0 {
		return (*C.uchar)(unsafe.Pointer(&zeroByte[0]))
	}
	return (*C.uchar)(unsafe.Pointer(&p[0]))
}

func serialPtr(p []byte) *C.uchar {
	if p == nil {
		return nil
	}
	return (*C.uchar)(unsafe.Pointer(&p[0]))
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func rvOf(rv C.uint32_t) gosdf.RV {
	return gosdf.RV(uint32(rv))
}

func nativeEnumUkey(fn, dev unsafe.Pointer) ([]UkeyInfo, gosdf.RV) {
	var list C.UKEYLIST
	count := C.uint32_t(10)
	rv := C.shudun_host_enum_ukey(fn, dev, &list, &count)
	if rv != 0 {
		return nil, rvOf(rv)
	}
	n := int(count)
	if n < 0 {
		n = 0
	}
	if n > 10 {
		n = 10
	}
	out := make([]UkeyInfo, 0, n)
	for i := 0; i < n; i++ {
		st := &list.UkeyState[i]
		serial := C.GoBytes(unsafe.Pointer(&st.UkeySerial[0]), C.int(32))
		name := C.GoBytes(unsafe.Pointer(&st.UkeypName[0]), C.int(16))
		out = append(out, UkeyInfo{
			Serial: cstr(serial),
			Flag:   uint8(st.UkeyFlag),
			Name:   cstr(name),
		})
	}
	return out, gosdf.SDR_OK
}

func nativeUserAdd(fn, dev unsafe.Pointer, serial, pwd []byte, pwdLen, index uint32) (int, gosdf.RV) {
	var userNum C.int
	rv := C.shudun_host_user_add(fn, dev, serialPtr(serial), bytePtr(pwd),
		C.uint32_t(pwdLen), C.uint32_t(index), &userNum)
	return int(userNum), rvOf(rv)
}

func nativeUserLogin(fn, dev unsafe.Pointer, role uint32, serial, pwd []byte, pwdLen uint32) (uint32, uint32, gosdf.RV) {
	var index, adminNum C.uint32_t
	rv := C.shudun_host_user_login(fn, dev, C.uint32_t(role), serialPtr(serial),
		bytePtr(pwd), C.uint32_t(pwdLen), &index, &adminNum)
	return uint32(index), uint32(adminNum), rvOf(rv)
}

func nativeUserLogout(fn, dev unsafe.Pointer) gosdf.RV {
	return rvOf(C.shudun_host_user_logout(fn, dev))
}

func nativeDevLoginStatus(fn, dev unsafe.Pointer) (uint8, gosdf.RV) {
	var st C.uchar
	rv := C.shudun_dev_login_status(fn, dev, &st)
	return uint8(st), rvOf(rv)
}

func nativeDevAllStatus(fn, dev unsafe.Pointer) (DeviceAllStatus, gosdf.RV) {
	var st C.DEVICEALLSTATUS
	rv := C.shudun_dev_all_status(fn, dev, &st)
	if rv != 0 {
		return DeviceAllStatus{}, rvOf(rv)
	}
	return DeviceAllStatus{
		VisitState:          uint8(st.VisitState),
		LogInStatus:         uint8(st.LogInStatus),
		SuperAdminLogInFlag: uint8(st.SuperAdminLogInFlag),
		AdminLogInNum:       uint8(st.AdminLogInNum),
		AdminCreateNum:      uint8(st.AdminCreateNum),
		OperCreateNum:       uint8(st.OperCreateNum),
		SuperAdminCreateNum: uint8(st.SuperAdminCreateNum),
	}, gosdf.SDR_OK
}

func nativeGenerateDeviceKey(fn, dev unsafe.Pointer, pwd []byte) gosdf.RV {
	return rvOf(C.shudun_generate_device_key(fn, dev, bytePtr(pwd), C.uint32_t(len(pwd))))
}

func nativeGenerateKEK(fn, dev unsafe.Pointer, index, bits uint32) gosdf.RV {
	return rvOf(C.shudun_generate_kek(fn, dev, C.uint32_t(index), C.uint32_t(bits)))
}

func nativeDeleteKEK(fn, dev unsafe.Pointer, index uint32) gosdf.RV {
	return rvOf(C.shudun_delete_kek(fn, dev, C.uint32_t(index)))
}

func nativeGetKeyStatus(fn, dev unsafe.Pointer, keyType uint32, buf []byte) gosdf.RV {
	return rvOf(C.shudun_get_key_status(fn, dev, C.uint32_t(keyType), bytePtr(buf)))
}

func nativeGetKeyNum(fn, dev unsafe.Pointer) (KeyNum, gosdf.RV) {
	var num C.KEYNUM
	rv := C.shudun_get_key_num(fn, dev, &num)
	if rv != 0 {
		return KeyNum{}, rvOf(rv)
	}
	return KeyNum{
		ECC:     int(num.ECCNum),
		RSA1024: int(num.RSA1024Num),
		RSA2048: int(num.RSA2048Num),
		KEK:     int(num.KEKNum),
		INKey:   int(num.INkeyNum),
		Session: int(num.SessKeyNum),
	}, gosdf.SDR_OK
}

func nativeBackupKeyData(fn, dev unsafe.Pointer, buf []byte, n *uint32) gosdf.RV {
	ln := C.uint32_t(*n)
	rv := C.shudun_backup_key_data(fn, dev, bytePtr(buf), &ln)
	*n = uint32(ln)
	return rvOf(rv)
}

func nativeRecoveryKeyData(fn, dev unsafe.Pointer, data []byte) gosdf.RV {
	return rvOf(C.shudun_recovery_key_data(fn, dev, bytePtr(data), C.uint32_t(len(data))))
}

func nativeRecoverAuthorize(fn, dev unsafe.Pointer, serial, pwd []byte, pwdLen uint32) (uint32, gosdf.RV) {
	var adminNum C.uint32_t
	rv := C.shudun_recover_authorize(fn, dev, serialPtr(serial), bytePtr(pwd),
		C.uint32_t(pwdLen), &adminNum)
	return uint32(adminNum), rvOf(rv)
}

func nativeRecoverAuthorizeCancel(fn, dev unsafe.Pointer) gosdf.RV {
	return rvOf(C.shudun_recover_authorize_cancel(fn, dev))
}

func nativeHMACInit(fn, session, key unsafe.Pointer, alg uint32) gosdf.RV {
	return rvOf(C.shudun_hmac_init(fn, session, key, C.uint32_t(alg)))
}

func nativeHMACUpdate(fn, session unsafe.Pointer, data []byte) gosdf.RV {
	return rvOf(C.shudun_hmac_update(fn, session, bytePtr(data), C.uint32_t(len(data))))
}

func nativeEncrypt(fn, session, key unsafe.Pointer, alg gosdf.ALGID, iv, data, out []byte) (int, gosdf.RV) {
	outLen := C.uint32_t(len(out))
	rv := C.shudun_encrypt(fn, session, key, C.uint32_t(alg),
		bytePtr(iv), bytePtr(data), C.uint32_t(len(data)), bytePtr(out), &outLen)
	return int(outLen), rvOf(rv)
}

func nativeDecrypt(fn, session, key unsafe.Pointer, alg gosdf.ALGID, iv, data, out []byte) (int, gosdf.RV) {
	outLen := C.uint32_t(len(out))
	rv := C.shudun_decrypt(fn, session, key, C.uint32_t(alg),
		bytePtr(iv), bytePtr(data), C.uint32_t(len(data)), bytePtr(out), &outLen)
	return int(outLen), rvOf(rv)
}

func nativeDeleteUserKeyPair(fn, dev unsafe.Pointer, index, keyType uint32) gosdf.RV {
	return rvOf(C.shudun_delete_user_key_pair(fn, dev, C.uint32_t(index), C.uint32_t(keyType)))
}

func nativeDestroyINKey(fn, dev unsafe.Pointer, index uint32) gosdf.RV {
	return rvOf(C.shudun_destroy_inkey(fn, dev, C.uint32_t(index)))
}

func nativeHMACFinal(fn, session unsafe.Pointer) ([]byte, gosdf.RV) {
	out := make([]byte, 64)
	n := C.uint32_t(len(out))
	rv := C.shudun_hmac_final(fn, session, bytePtr(out), &n)
	if rv != 0 {
		return nil, rvOf(rv)
	}
	if uint32(n) > uint32(len(out)) {
		n = C.uint32_t(len(out))
	}
	return out[:uint32(n)], gosdf.SDR_OK
}

// abiLayout 返回 C 侧厂商结构体尺寸,供无卡 ABI 测试核对 pack(1) 布局.
func abiLayout() (ukeyState, ukeyList, keyNum, allStatus int) {
	return int(C.sizeof_UKEYSTATE), int(C.sizeof_UKEYLIST),
		int(C.sizeof_KEYNUM), int(C.sizeof_DEVICEALLSTATUS)
}
