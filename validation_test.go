package shudun

import (
	"errors"
	"strings"
	"testing"

	"github.com/jeffrey1205/gosdf"
)

func TestConstantsAndTypes(t *testing.T) {
	if AlgHMACSM3 != 0x00100001 {
		t.Errorf("AlgHMACSM3 = %#x, want 0x00100001", AlgHMACSM3)
	}
	if MaxCBCMACDataLen != 16*1024 {
		t.Errorf("MaxCBCMACDataLen = %d, want 16384", MaxCBCMACDataLen)
	}
	if AlgAES128ECB != 0x00004001 || AlgAES128CBC != 0x00004002 ||
		AlgAES256ECB != 0x00010001 || AlgAES256CBC != 0x00010002 {
		t.Errorf("AES alg constants changed: %#x %#x %#x %#x",
			uint32(AlgAES128ECB), uint32(AlgAES128CBC),
			uint32(AlgAES256ECB), uint32(AlgAES256CBC))
	}
	if KeyTypeSession != 1 || KeyTypeKEK != 2 || KeyTypeINKey != 3 || KeyTypeSM2 != 4 || KeyTypeRSA != 5 {
		t.Errorf("KeyType values changed: %d %d %d %d %d",
			KeyTypeSession, KeyTypeKEK, KeyTypeINKey, KeyTypeSM2, KeyTypeRSA)
	}
	if RoleAdmin != 1 || RoleOperator != 2 {
		t.Errorf("Role values = %d/%d, want 1/2", RoleAdmin, RoleOperator)
	}
	wantStatus := map[DevStatus]string{
		StatusFactory: "Factory", StatusInitial: "Initial", StatusReady: "Ready",
		StatusWorking: "Working", StatusManagement: "Management", StatusNoVisit: "NoVisit",
		StatusEnd: "End",
	}
	for st, name := range wantStatus {
		if got := st.String(); got != name {
			t.Errorf("DevStatus(%d).String() = %q, want %q", st, got, name)
		}
	}
	if got := DevStatus(99).String(); got != "Unknown" {
		t.Errorf("DevStatus(99).String() = %q, want Unknown", got)
	}

	admin := UkeyInfo{Flag: UkeyFlagAdmin1}
	if !admin.IsAdmin() || admin.IsOperator() {
		t.Error("UkeyInfo(Admin1) role mismatch")
	}
	for f := uint8(0); f <= 0x0c; f++ {
		u := UkeyInfo{Flag: f}
		wantAdmin := f >= 1 && f <= 3
		wantOper := f >= 4 && f <= 0x0a
		if u.IsAdmin() != wantAdmin || u.IsOperator() != wantOper {
			t.Errorf("UkeyInfo(Flag=%#x) admin/oper = %v/%v, want %v/%v",
				f, u.IsAdmin(), u.IsOperator(), wantAdmin, wantOper)
		}
	}
}

func TestValidationHelpers(t *testing.T) {
	op := "SD_Test"
	for _, n := range []int{0, 7, 17, 32} {
		if err := validatePIN(make([]byte, n), op); !errors.Is(err, gosdf.SDR_INARGERR) {
			t.Errorf("validatePIN(len=%d) error = %v, want SDR_INARGERR", n, err)
		}
	}
	for _, n := range []int{8, 15, 16} {
		if err := validatePIN(make([]byte, n), op); err != nil {
			t.Errorf("validatePIN(len=%d) error = %v, want nil", n, err)
		}
	}

	got, err := encodeSerial("", op)
	if err != nil || got != nil {
		t.Errorf("encodeSerial(empty) = %v, %v; want nil, nil", got, err)
	}
	got, err = encodeSerial("UKADMIN01", op)
	if err != nil || string(got) != "UKADMIN01\x00" {
		t.Errorf("encodeSerial(UKADMIN01) = %q, %v", got, err)
	}
	if _, err := encodeSerial(strings.Repeat("A", 31), op); err != nil {
		t.Errorf("encodeSerial(len=31) error = %v, want nil", err)
	}
	if _, err := encodeSerial(strings.Repeat("A", 32), op); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("encodeSerial(len=32) error = %v, want SDR_INARGERR", err)
	}
	if _, err := encodeSerial("AB\x00CD", op); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("encodeSerial(embedded NUL) error = %v, want SDR_INARGERR", err)
	}
}

func TestVendorErrorCodes(t *testing.T) {
	if SDR_USERAUTH != gosdf.SDR_BASE+0x28 {
		t.Errorf("SDR_USERAUTH = %#x", SDR_USERAUTH)
	}
	err := rvErr("SD_Test", SDR_USERAUTH)
	if !errors.Is(err, SDR_USERAUTH) || !errors.Is(err, gosdf.RV(gosdf.SDR_BASE+0x28)) {
		t.Errorf("rvErr chain broken: %v", err)
	}
	if !strings.Contains(err.Error(), "SD_Test") || !strings.Contains(err.Error(), "0x01000028") {
		t.Errorf("rvErr text = %q", err.Error())
	}
	if !errors.Is(argErr("op"), gosdf.SDR_INARGERR) {
		t.Error("argErr not wrapping SDR_INARGERR")
	}
}
