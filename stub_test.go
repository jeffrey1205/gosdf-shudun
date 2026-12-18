package shudun

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/jeffrey1205/gosdf"
)

var (
	stubSO         string
	stubNoHMACSO   string
	stubDir        string
	stubSkipReason string
)

func TestMain(m *testing.M) {
	if cc, err := exec.LookPath("cc"); err == nil {
		if dir, err := os.MkdirTemp("", "shudun-stub"); err == nil {
			stubDir = dir
			so := filepath.Join(dir, "libshudun_stub.so")
			out, err := exec.Command(cc, "-shared", "-fPIC", "-I.", "-o", so,
				filepath.Join("testdata", "shudun_stub.c")).CombinedOutput()
			if err != nil {
				stubSkipReason = fmt.Sprintf("shudun_stub build failed: %v (%s)", err, out)
				os.RemoveAll(dir)
				stubDir = ""
			} else {
				stubSO = so
				soNH := filepath.Join(dir, "libshudun_stub_nohmac.so")
				out, err := exec.Command(cc, "-shared", "-fPIC", "-I.", "-DSHUDUN_STUB_OMIT_HMAC",
					"-o", soNH, filepath.Join("testdata", "shudun_stub.c")).CombinedOutput()
				if err != nil {
					stubSkipReason = fmt.Sprintf("shudun_stub nohmac build failed: %v (%s)", err, out)
					stubSO = ""
					os.RemoveAll(dir)
					stubDir = ""
				} else {
					stubNoHMACSO = soNH
				}
			}
		} else {
			stubSkipReason = fmt.Sprintf("MkdirTemp: %v", err)
		}
	} else {
		stubSkipReason = "cc not available, stub tests skipped"
	}
	code := m.Run()
	if stubDir != "" {
		os.RemoveAll(stubDir)
	}
	os.Exit(code)
}

func openStubSO(t *testing.T, so string) *Device {
	t.Helper()
	if so == "" {
		t.Skip(stubSkipReason)
	}
	d, err := Open(so)
	if err != nil {
		t.Fatalf("Open(%s): %v", so, err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func openStub(t *testing.T) *Device {
	t.Helper()
	return openStubSO(t, stubSO)
}

var testPIN = []byte("12345678")

func makeReady(t *testing.T, d *Device) {
	t.Helper()
	if err := d.GenerateDeviceKey(testPIN); err != nil {
		t.Fatalf("GenerateDeviceKey: %v", err)
	}
	for i := uint32(0); i < 3; i++ {
		serial := fmt.Sprintf("UKADMIN%02d", i+1)
		n, err := d.HostUserAdd(serial, testPIN, i)
		if err != nil {
			t.Fatalf("HostUserAdd(%d): %v", i, err)
		}
		if n != int(i+1) {
			t.Fatalf("HostUserAdd(%d) userNum = %d, want %d", i, n, i+1)
		}
	}
}

func makeManagement(t *testing.T, d *Device) {
	t.Helper()
	makeReady(t, d)
	if err := d.LoginManagement(
		AdminCredential{Serial: "UKADMIN01", Password: testPIN},
		AdminCredential{Serial: "UKADMIN02", Password: testPIN},
	); err != nil {
		t.Fatalf("LoginManagement: %v", err)
	}
	st, err := d.DevLogInStatus()
	if err != nil {
		t.Fatalf("DevLogInStatus: %v", err)
	}
	if st != StatusManagement {
		t.Fatalf("status after LoginManagement = %v, want Management", st)
	}
}

func TestOpenAndSymbols(t *testing.T) {
	d := openStub(t)
	if d.Gosdf() == nil {
		t.Fatal("Gosdf() = nil")
	}
	syms := d.Symbols()
	if len(syms) != 20 {
		t.Fatalf("Symbols() len = %d, want 20", len(syms))
	}
	for _, s := range syms {
		if !s.Present {
			t.Errorf("symbol %s missing, want present", s.Name)
		}
	}
	if missing := d.MissingSymbols(); len(missing) != 0 {
		t.Errorf("MissingSymbols() = %v, want empty", missing)
	}
	if _, err := Open(filepath.Join(t.TempDir(), "no-such.so")); err == nil {
		t.Error("Open(nonexistent) returned nil error")
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := d.DevLogInStatus(); !errors.Is(err, gosdf.SDR_NOTSUPPORT) {
		t.Errorf("DevLogInStatus after Close error = %v, want SDR_NOTSUPPORT", err)
	}
	if err := d.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}

func TestDeviceManagementFlow(t *testing.T) {
	d := openStub(t)
	st, err := d.DevLogInStatus()
	if err != nil || st != StatusFactory {
		t.Fatalf("initial status = %v, %v; want Factory, nil", st, err)
	}

	ukeys, err := d.EnumUkey()
	if err != nil {
		t.Fatalf("EnumUkey: %v", err)
	}
	if len(ukeys) != 4 {
		t.Fatalf("EnumUkey len = %d, want 4", len(ukeys))
	}
	wantSerials := []string{"UKADMIN01", "UKADMIN02", "UKADMIN03", "UKOPER01"}
	for i, u := range ukeys {
		if u.Serial != wantSerials[i] || u.Flag != uint8(i+1) || u.Name != fmt.Sprintf("UKEY%d", i+1) {
			t.Errorf("ukeys[%d] = %+v", i, u)
		}
	}

	if err := d.GenerateDeviceKey([]byte("1234567")); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("GenerateDeviceKey(short pin) error = %v, want SDR_INARGERR", err)
	}
	if err := d.GenerateDeviceKey(testPIN); err != nil {
		t.Fatalf("GenerateDeviceKey: %v", err)
	}
	if st, _ := d.DevLogInStatus(); st != StatusInitial {
		t.Fatalf("status after GenerateDeviceKey = %v, want Initial", st)
	}
	if err := d.GenerateDeviceKey(testPIN); !errors.Is(err, SDR_STATEERR) {
		t.Errorf("second GenerateDeviceKey error = %v, want SDR_STATEERR", err)
	}

	if _, err := d.HostUserAdd("UKADMIN01", []byte("1234567"), 0); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("HostUserAdd(short pin) error = %v", err)
	}
	if _, err := d.HostUserAdd("UKADMIN01", testPIN, 10); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("HostUserAdd(index 10) error = %v", err)
	}
	if _, err := d.HostUserAdd("UKADMIN01", testPIN, 0); err != nil {
		t.Fatalf("HostUserAdd(0): %v", err)
	}
	if _, err := d.HostUserAdd("UKADMIN02", testPIN, 1); err != nil {
		t.Fatalf("HostUserAdd(1): %v", err)
	}
	if st, _ := d.DevLogInStatus(); st != StatusInitial {
		t.Fatalf("status after 2 users = %v, want Initial (3 admins required)", st)
	}
	if _, err := d.HostUserAdd("UKADMIN03", testPIN, 2); err != nil {
		t.Fatalf("HostUserAdd(2): %v", err)
	}
	if st, _ := d.DevLogInStatus(); st != StatusReady {
		t.Fatalf("status after 3 users = %v, want Ready", st)
	}

	if _, _, err := d.HostUserLogin(Role(3), "UKADMIN01", testPIN); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("HostUserLogin(role 3) error = %v", err)
	}
	if _, _, err := d.HostUserLogin(RoleAdmin, "UKADMIN01", []byte("87654321")); !errors.Is(err, SDR_USERAUTH) {
		t.Errorf("HostUserLogin(wrong pwd) error = %v, want SDR_USERAUTH", err)
	}
	idx, admins, err := d.HostUserLogin(RoleAdmin, "UKADMIN01", testPIN)
	if err != nil || idx != 0 || admins != 1 {
		t.Fatalf("HostUserLogin(admin1) = %d, %d, %v; want 0,1,nil", idx, admins, err)
	}
	if _, _, err := d.HostUserLogin(RoleAdmin, "UKADMIN01", testPIN); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("duplicate admin login error = %v, want SDR_INARGERR", err)
	}
	idx, admins, err = d.HostUserLogin(RoleAdmin, "UKADMIN02", testPIN)
	if err != nil || idx != 1 || admins != 2 {
		t.Fatalf("HostUserLogin(admin2) = %d, %d, %v; want 1,2,nil", idx, admins, err)
	}
	st, _ = d.DevLogInStatus()
	if st != StatusManagement {
		t.Fatalf("status after 2 admin logins = %v, want Management", st)
	}
	alls, err := d.DevAllStatus()
	if err != nil {
		t.Fatalf("DevAllStatus: %v", err)
	}
	if alls.LogInStatus != uint8(StatusManagement) || alls.AdminLogInNum != 2 ||
		alls.AdminCreateNum != 3 || alls.OperCreateNum != 1 || alls.VisitState != 1 {
		t.Errorf("DevAllStatus = %+v", alls)
	}
	if err := d.HostUserLogout(); err != nil {
		t.Fatalf("HostUserLogout: %v", err)
	}
	if st, _ := d.DevLogInStatus(); st != StatusReady {
		t.Fatalf("status after logout = %v, want Ready", st)
	}

	idx, admins, err = d.HostUserLogin(RoleOperator, "UKOPER01", testPIN)
	if err != nil || idx != 3 || admins != 0 {
		t.Fatalf("operator login = %d, %d, %v; want 3,0,nil", idx, admins, err)
	}
	if st, _ := d.DevLogInStatus(); st != StatusWorking {
		t.Fatalf("status after operator login = %v, want Working", st)
	}
	if err := d.HostUserLogout(); err != nil {
		t.Fatalf("operator logout: %v", err)
	}

	if err := d.LoginManagement(
		AdminCredential{Serial: "UKADMIN01", Password: testPIN},
		AdminCredential{Serial: "UKADMIN01", Password: testPIN},
	); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("LoginManagement(same serial) error = %v, want SDR_INARGERR", err)
	}
}

func TestKEKLifecycle(t *testing.T) {
	d := openStub(t)

	if err := d.GenerateKEK(0, 128); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("GenerateKEK(index 0) error = %v", err)
	}
	if err := d.GenerateKEK(513, 128); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("GenerateKEK(index 513) error = %v", err)
	}
	if err := d.GenerateKEK(1, 192); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("GenerateKEK(bits 192) error = %v", err)
	}
	if err := d.DeleteKEK(0); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("DeleteKEK(index 0) error = %v", err)
	}
	if err := d.GenerateKEK(1, 128); !errors.Is(err, SDR_STATEERR) {
		t.Errorf("GenerateKEK(factory state) error = %v, want SDR_STATEERR", err)
	}

	makeManagement(t, d)
	if err := d.GenerateKEK(1, 128); err != nil {
		t.Fatalf("GenerateKEK(1,128): %v", err)
	}
	if err := d.GenerateKEK(512, 256); err != nil {
		t.Fatalf("GenerateKEK(512,256): %v", err)
	}
	status, err := d.GetKeyStatus(KeyTypeKEK)
	if err != nil {
		t.Fatalf("GetKeyStatus(KEK): %v", err)
	}
	if len(status) != 512 {
		t.Fatalf("KEK status len = %d, want 512", len(status))
	}
	if status[0] != 2 || status[511] != 4 {
		t.Errorf("KEK status[0]=%d status[511]=%d, want 2 and 4", status[0], status[511])
	}
	if status[1] != 0 {
		t.Errorf("KEK status[1]=%d, want 0", status[1])
	}

	for kt, wantLen := range map[KeyType]int{
		KeyTypeSession: 4096, KeyTypeKEK: 512, KeyTypeINKey: 1024, KeyTypeSM2: 512, KeyTypeRSA: 256,
	} {
		buf, err := d.GetKeyStatus(kt)
		if err != nil {
			t.Fatalf("GetKeyStatus(%d): %v", kt, err)
		}
		if len(buf) != wantLen {
			t.Errorf("GetKeyStatus(%d) len = %d, want %d", kt, len(buf), wantLen)
		}
		if kt != KeyTypeKEK && (buf[0] == 0 || buf[len(buf)-1] == 0) {
			t.Errorf("GetKeyStatus(%d) data not filled end-to-end", kt)
		}
	}
	if _, err := d.GetKeyStatus(KeyType(0)); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("GetKeyStatus(0) error = %v", err)
	}
	if _, err := d.GetKeyStatus(KeyType(6)); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("GetKeyStatus(6) error = %v", err)
	}

	num, err := d.GetKeyNum()
	if err != nil {
		t.Fatalf("GetKeyNum: %v", err)
	}
	if num.KEK != 2 {
		t.Errorf("GetKeyNum.KEK = %d, want 2", num.KEK)
	}
	if err := d.DeleteKEK(1); err != nil {
		t.Fatalf("DeleteKEK(1): %v", err)
	}
	if err := d.DeleteKEK(1); !errors.Is(err, gosdf.SDR_KEYNOTEXIST) {
		t.Errorf("second DeleteKEK(1) error = %v, want SDR_KEYNOTEXIST", err)
	}
	status, _ = d.GetKeyStatus(KeyTypeKEK)
	if status[0] != 0 {
		t.Errorf("KEK status[0] after delete = %d, want 0", status[0])
	}
	if num, _ := d.GetKeyNum(); num.KEK != 1 {
		t.Errorf("GetKeyNum.KEK after delete = %d, want 1", num.KEK)
	}

	if err := d.HostUserLogout(); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if err := d.GenerateKEK(2, 128); !errors.Is(err, SDR_STATEERR) {
		t.Errorf("GenerateKEK(out of management) error = %v, want SDR_STATEERR", err)
	}
	if err := d.DeleteKEK(512); !errors.Is(err, SDR_STATEERR) {
		t.Errorf("DeleteKEK(out of management) error = %v, want SDR_STATEERR", err)
	}
}

func TestDeleteUserKeyPairAndDestroyINKey(t *testing.T) {
	d := openStub(t)

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"SM2 index 0", d.DeleteUserKeyPair(0, KeyTypeSM2)},
		{"SM2 index 513", d.DeleteUserKeyPair(513, KeyTypeSM2)},
		{"RSA index 512", d.DeleteUserKeyPair(512, KeyTypeRSA)},
		{"RSA index 769", d.DeleteUserKeyPair(769, KeyTypeRSA)},
		{"bad key type", d.DeleteUserKeyPair(1, KeyTypeKEK)},
	} {
		if !errors.Is(tc.err, gosdf.SDR_INARGERR) {
			t.Errorf("DeleteUserKeyPair(%s) error = %v, want SDR_INARGERR", tc.name, tc.err)
		}
	}
	if err := d.DeleteUserKeyPair(1, KeyTypeSM2); err != nil {
		t.Errorf("DeleteUserKeyPair(SM2 1) error = %v", err)
	}
	if err := d.DeleteUserKeyPair(512, KeyTypeSM2); err != nil {
		t.Errorf("DeleteUserKeyPair(SM2 512) error = %v", err)
	}
	if err := d.DeleteUserKeyPair(513, KeyTypeRSA); err != nil {
		t.Errorf("DeleteUserKeyPair(RSA 513) error = %v", err)
	}
	if err := d.DeleteUserKeyPair(768, KeyTypeRSA); err != nil {
		t.Errorf("DeleteUserKeyPair(RSA 768) error = %v", err)
	}
	if err := d.DestroyINKey(0); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("DestroyINKey(0) error = %v, want SDR_INARGERR", err)
	}
	if err := d.DestroyINKey(1025); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("DestroyINKey(1025) error = %v, want SDR_INARGERR", err)
	}
	if err := d.DestroyINKey(1); err != nil {
		t.Errorf("DestroyINKey(1) error = %v", err)
	}
	if err := d.DestroyINKey(1024); err != nil {
		t.Errorf("DestroyINKey(1024) error = %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := d.DeleteUserKeyPair(1, KeyTypeSM2); !errors.Is(err, gosdf.SDR_NOTSUPPORT) {
		t.Errorf("DeleteUserKeyPair after Close error = %v, want SDR_NOTSUPPORT", err)
	}
	if err := d.DestroyINKey(1); !errors.Is(err, gosdf.SDR_NOTSUPPORT) {
		t.Errorf("DestroyINKey after Close error = %v, want SDR_NOTSUPPORT", err)
	}
}

func TestBackupRecovery(t *testing.T) {
	d := openStub(t)
	makeManagement(t, d)
	if err := d.GenerateKEK(1, 128); err != nil {
		t.Fatalf("GenerateKEK: %v", err)
	}
	backup, err := d.BackupKeyData()
	if err != nil {
		t.Fatalf("BackupKeyData: %v", err)
	}
	wantLen := 2*1024*1024 + 4096
	if len(backup) != wantLen {
		t.Fatalf("backup len = %d, want %d (2MiB→4MiB retry)", len(backup), wantLen)
	}
	if string(backup[:4]) != "SDBK" || backup[4] != byte((4*7+3)&0xff) {
		t.Errorf("backup content header/pattern mismatch: %x", backup[:8])
	}

	if err := d.RecoveryKeyData(backup); !errors.Is(err, SDR_STATEERR) {
		t.Errorf("RecoveryKeyData(with existing key) error = %v, want SDR_STATEERR", err)
	}
	if err := d.DeleteKEK(1); err != nil {
		t.Fatalf("DeleteKEK: %v", err)
	}
	if err := d.RecoveryKeyData(nil); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("RecoveryKeyData(nil) error = %v, want SDR_INARGERR", err)
	}
	if err := d.RecoveryKeyData(make([]byte, 16)); !errors.Is(err, gosdf.SDR_ENCDATAERR) {
		t.Errorf("RecoveryKeyData(short) error = %v, want SDR_ENCDATAERR", err)
	}
	if err := d.RecoveryKeyData(backup); err != nil {
		t.Fatalf("RecoveryKeyData: %v", err)
	}
	if num, _ := d.GetKeyNum(); num.KEK != 1 {
		t.Errorf("KEK count after recovery = %d, want 1", num.KEK)
	}
	status, _ := d.GetKeyStatus(KeyTypeKEK)
	if status[0] != 2 {
		t.Errorf("KEK status[0] after recovery = %d, want 2", status[0])
	}

	if err := d.HostUserLogout(); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, err := d.BackupKeyData(); !errors.Is(err, SDR_STATEERR) {
		t.Errorf("BackupKeyData(out of management) error = %v, want SDR_STATEERR", err)
	}
}

func TestRecoverAuthorize(t *testing.T) {
	d := openStub(t)
	if err := d.GenerateDeviceKey(testPIN); err != nil {
		t.Fatalf("GenerateDeviceKey: %v", err)
	}
	if _, err := d.RecoverAuthorize("UKADMIN01", []byte("short")); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("RecoverAuthorize(short pin) error = %v", err)
	}
	if _, err := d.RecoverAuthorize("UKADMIN01", []byte("87654321")); !errors.Is(err, SDR_USERAUTH) {
		t.Errorf("RecoverAuthorize(wrong pwd) error = %v, want SDR_USERAUTH", err)
	}
	n, err := d.RecoverAuthorize("UKADMIN01", testPIN)
	if err != nil || n != 1 {
		t.Fatalf("RecoverAuthorize(admin1) = %d, %v; want 1,nil", n, err)
	}
	if _, err := d.RecoverAuthorize("UKADMIN01", testPIN); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("duplicate RecoverAuthorize error = %v, want SDR_INARGERR", err)
	}
	n, err = d.RecoverAuthorize("UKADMIN02", testPIN)
	if err != nil || n != 2 {
		t.Fatalf("RecoverAuthorize(admin2) = %d, %v; want 2,nil", n, err)
	}
	if err := d.RecoverAuthorizeCancel(); err != nil {
		t.Fatalf("RecoverAuthorizeCancel: %v", err)
	}
	if err := d.CompleteRecoverAuthorize(
		AdminCredential{Serial: "UKADMIN02", Password: testPIN},
		AdminCredential{Serial: "UKADMIN03", Password: testPIN},
	); err != nil {
		t.Fatalf("CompleteRecoverAuthorize: %v", err)
	}
	if err := d.CompleteRecoverAuthorize(
		AdminCredential{Serial: "UKADMIN01", Password: testPIN},
		AdminCredential{Serial: "UKADMIN01", Password: testPIN},
	); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("CompleteRecoverAuthorize(same serial) error = %v", err)
	}

	// 就绪态不允许授权.
	d2 := openStub(t)
	makeReady(t, d2)
	if _, err := d2.RecoverAuthorize("UKADMIN01", testPIN); !errors.Is(err, SDR_STATEERR) {
		t.Errorf("RecoverAuthorize(ready state) error = %v, want SDR_STATEERR", err)
	}
}

func TestHMAC(t *testing.T) {
	d := openStub(t)
	sess, err := d.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() { sess.Close() })
	if sess.Gosdf() == nil {
		t.Fatal("Session.Gosdf() = nil")
	}
	key, err := sess.Gosdf().ImportKey([]byte("0123456789abcdef"))
	if err != nil {
		t.Fatalf("ImportKey: %v", err)
	}
	t.Cleanup(func() { key.Destroy() })

	if _, err := sess.NewHMAC(key, 0x00000008); !errors.Is(err, gosdf.SDR_ALGNOTSUPPORT) {
		t.Errorf("NewHMAC(alg 0x08) error = %v, want SDR_ALGNOTSUPPORT", err)
	}

	data := make([]byte, 40000)
	for i := range data {
		data[i] = byte(i*13 + 7)
	}
	one, err := sess.HMAC(key, AlgHMACSM3, data)
	if err != nil {
		t.Fatalf("HMAC(40k, chunked): %v", err)
	}
	if len(one) != 32 {
		t.Fatalf("HMAC len = %d, want 32", len(one))
	}
	h, err := sess.NewHMAC(key, AlgHMACSM3)
	if err != nil {
		t.Fatalf("NewHMAC: %v", err)
	}
	if err := h.Update(data[:7000]); err != nil {
		t.Fatalf("Update part1: %v", err)
	}
	if err := h.Update(nil); err != nil {
		t.Fatalf("Update(empty): %v", err)
	}
	if err := h.Update(data[7000:]); err != nil {
		t.Fatalf("Update part2: %v", err)
	}
	got, err := h.Final()
	if err != nil {
		t.Fatalf("Final: %v", err)
	}
	if !bytes.Equal(got, one) {
		t.Errorf("multi-part HMAC != one-shot\n got %x\nwant %x", got, one)
	}
	if _, err := h.Final(); !errors.Is(err, gosdf.SDR_STEPERR) {
		t.Errorf("double Final error = %v, want SDR_STEPERR", err)
	}
	if err := h.Update([]byte("x")); !errors.Is(err, gosdf.SDR_STEPERR) {
		t.Errorf("Update after Final error = %v, want SDR_STEPERR", err)
	}

	empty, err := sess.HMAC(key, AlgHMACSM3, nil)
	if err != nil || len(empty) != 32 {
		t.Errorf("HMAC(empty) = len %d, err %v; want len 32, nil", len(empty), err)
	}

	// key 已销毁 → SDR_KEYNOTEXIST;nil key/非法会话 → SDR_INARGERR.
	key2, err := sess.Gosdf().ImportKey([]byte("fedcba9876543210"))
	if err != nil {
		t.Fatalf("ImportKey key2: %v", err)
	}
	if err := key2.Destroy(); err != nil {
		t.Fatalf("Destroy key2: %v", err)
	}
	if _, err := sess.NewHMAC(key2, AlgHMACSM3); !errors.Is(err, gosdf.SDR_KEYNOTEXIST) {
		t.Errorf("NewHMAC(destroyed key) error = %v, want SDR_KEYNOTEXIST", err)
	}
	if _, err := sess.NewHMAC(nil, AlgHMACSM3); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("NewHMAC(nil key) error = %v, want SDR_INARGERR", err)
	}
	var nilSess *Session
	if _, err := nilSess.NewHMAC(key, AlgHMACSM3); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("nil session NewHMAC error = %v, want SDR_INARGERR", err)
	}

	// 会话关闭后 Update/Final → SDR_NOTSUPPORT.
	h2, err := sess.NewHMAC(key, AlgHMACSM3)
	if err != nil {
		t.Fatalf("NewHMAC h2: %v", err)
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("Session.Close: %v", err)
	}
	if err := h2.Update([]byte("abc")); !errors.Is(err, gosdf.SDR_NOTSUPPORT) {
		t.Errorf("Update after Close error = %v, want SDR_NOTSUPPORT", err)
	}
	if _, err := h2.Final(); !errors.Is(err, gosdf.SDR_NOTSUPPORT) {
		t.Errorf("Final after Close error = %v, want SDR_NOTSUPPORT", err)
	}
}

func TestMissingHMACSymbols(t *testing.T) {
	d := openStubSO(t, stubNoHMACSO)
	missing := d.MissingSymbols()
	want := map[string]bool{"SDF_HMACInit": true, "SDF_HMACUpdate": true, "SDF_HMACFinal": true}
	if len(missing) != len(want) {
		t.Fatalf("MissingSymbols() = %v, want exactly %v", missing, want)
	}
	for _, m := range missing {
		if !want[m] {
			t.Errorf("unexpected missing symbol %s", m)
		}
	}

	sess, err := d.NewSession()
	if err != nil {
		t.Fatalf("NewSession on no-hmac stub: %v", err)
	}
	t.Cleanup(func() { sess.Close() })
	key, err := sess.Gosdf().ImportKey([]byte("0123456789abcdef"))
	if err != nil {
		t.Fatalf("ImportKey: %v", err)
	}
	t.Cleanup(func() { key.Destroy() })
	if _, err := sess.NewHMAC(key, AlgHMACSM3); !errors.Is(err, gosdf.SDR_NOTSUPPORT) {
		t.Errorf("NewHMAC(no symbol) error = %v, want SDR_NOTSUPPORT", err)
	}
	// 其余功能不受影响.
	if st, err := d.DevLogInStatus(); err != nil || st != StatusFactory {
		t.Errorf("DevLogInStatus on no-hmac stub = %v, %v", st, err)
	}
}

func TestAES(t *testing.T) {
	d := openStub(t)
	sess, err := d.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() { sess.Close() })

	key16, err := sess.Gosdf().ImportKey(bytes.Repeat([]byte{0x11}, 16))
	if err != nil {
		t.Fatalf("ImportKey(16): %v", err)
	}
	t.Cleanup(func() { key16.Destroy() })
	key32, err := sess.Gosdf().ImportKey(bytes.Repeat([]byte{0x22}, 32))
	if err != nil {
		t.Fatalf("ImportKey(32): %v", err)
	}
	t.Cleanup(func() { key32.Destroy() })

	iv0 := bytes.Repeat([]byte{0x33}, 16)
	plain := make([]byte, 32)
	for i := range plain {
		plain[i] = byte(i + 1)
	}
	cases := []struct {
		name string
		key  *gosdf.Key
		alg  gosdf.ALGID
	}{
		{"AES128_ECB", key16, AlgAES128ECB},
		{"AES128_CBC", key16, AlgAES128CBC},
		{"AES256_ECB", key32, AlgAES256ECB},
		{"AES256_CBC", key32, AlgAES256CBC},
	}
	for _, tc := range cases {
		iv := append([]byte(nil), iv0...)
		ct, err := sess.EncryptAES(tc.key, tc.alg, iv, plain)
		if err != nil {
			t.Fatalf("%s EncryptAES: %v", tc.name, err)
		}
		if !bytes.Equal(iv, iv0) {
			t.Errorf("%s EncryptAES mutated iv: %x", tc.name, iv)
		}
		pt, err := sess.DecryptAES(tc.key, tc.alg, iv, ct)
		if err != nil {
			t.Fatalf("%s DecryptAES: %v", tc.name, err)
		}
		if !bytes.Equal(pt, plain) {
			t.Errorf("%s round trip mismatch: got %x want %x", tc.name, pt, plain)
		}
		if !bytes.Equal(iv, iv0) {
			t.Errorf("%s DecryptAES mutated iv: %x", tc.name, iv)
		}
	}
	// ECB 允许 iv==nil.
	ct, err := sess.EncryptAES(key16, AlgAES128ECB, nil, plain[:16])
	if err != nil || len(ct) != 16 {
		t.Fatalf("AES128_ECB nil iv = %d, %v", len(ct), err)
	}
	if got, err := sess.EncryptAES(key16, AlgAES128ECB, nil, nil); err != nil || len(got) != 0 {
		t.Errorf("EncryptAES(empty) = %x, %v; want empty, nil", got, err)
	}
	// 参数校验与错误路径.
	if _, err := sess.EncryptAES(nil, AlgAES128ECB, iv0, plain); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("EncryptAES(nil key) error = %v, want SDR_INARGERR", err)
	}
	if _, err := sess.EncryptAES(key16, gosdf.SM4_ECB, iv0, plain); !errors.Is(err, gosdf.SDR_ALGNOTSUPPORT) {
		t.Errorf("EncryptAES(SM4_ECB) error = %v, want SDR_ALGNOTSUPPORT", err)
	}
	if _, err := sess.EncryptAES(key16, AlgAES128ECB, make([]byte, 15), plain); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("EncryptAES(iv len 15) error = %v, want SDR_INARGERR", err)
	}
	if _, err := sess.EncryptAES(key16, AlgAES128ECB, iv0, make([]byte, 15)); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("EncryptAES(data len 15) error = %v, want SDR_INARGERR", err)
	}
	var nilSess *Session
	if _, err := nilSess.EncryptAES(key16, AlgAES128ECB, iv0, plain); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("nil Session.EncryptAES error = %v, want SDR_INARGERR", err)
	}
	deadKey, err := sess.Gosdf().ImportKey([]byte("0123456789abcdef"))
	if err != nil {
		t.Fatalf("ImportKey(dead): %v", err)
	}
	if err := deadKey.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if _, err := sess.EncryptAES(deadKey, AlgAES128ECB, iv0, plain); !errors.Is(err, gosdf.SDR_KEYNOTEXIST) {
		t.Errorf("EncryptAES(destroyed key) error = %v, want SDR_KEYNOTEXIST", err)
	}

	// KEK 包装封装:128/256 位会话密钥与厂商 AES 算法标识.
	wrapped, k1, err := sess.GenerateKeyWithKEK(1, 256, AlgAES256ECB)
	if err != nil {
		t.Fatalf("GenerateKeyWithKEK: %v", err)
	}
	t.Cleanup(func() { k1.Destroy() })
	k2, err := sess.ImportKeyWithKEK(1, AlgAES256ECB, wrapped)
	if err != nil {
		t.Fatalf("ImportKeyWithKEK: %v", err)
	}
	t.Cleanup(func() { k2.Destroy() })
	c1, err1 := sess.EncryptAES(k1, AlgAES256ECB, iv0, plain)
	c2, err2 := sess.EncryptAES(k2, AlgAES256ECB, iv0, plain)
	if err1 != nil || err2 != nil || !bytes.Equal(c1, c2) {
		t.Errorf("KEK wrapped keys differ: err=%v/%v ct=%x/%x", err1, err2, c1, c2)
	}
	var nilSess2 *Session
	if _, _, err := nilSess2.GenerateKeyWithKEK(1, 128, AlgAES256ECB); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("nil Session.GenerateKeyWithKEK error = %v, want SDR_INARGERR", err)
	}
	if _, err := nilSess2.ImportKeyWithKEK(1, AlgAES256ECB, wrapped); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("nil Session.ImportKeyWithKEK error = %v, want SDR_INARGERR", err)
	}
}

func TestCBCMAC(t *testing.T) {
	d := openStub(t)
	sess, err := d.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	t.Cleanup(func() { sess.Close() })
	key, err := sess.Gosdf().ImportKey([]byte("0123456789abcdef"))
	if err != nil {
		t.Fatalf("ImportKey: %v", err)
	}
	t.Cleanup(func() { key.Destroy() })

	data := make([]byte, 32)
	for i := range data {
		data[i] = byte(i + 1)
	}
	mac, err := CBCMAC(key, gosdf.SM4_MAC, data)
	if err != nil {
		t.Fatalf("CBCMAC: %v", err)
	}
	if len(mac) != 16 {
		t.Errorf("CBCMAC len = %d, want 16", len(mac))
	}
	mac3, err := CBCMACM3(key, gosdf.SM4_MAC, data)
	if err != nil {
		t.Fatalf("CBCMACM3: %v", err)
	}
	if len(mac3) != 16 {
		t.Errorf("CBCMACM3 len = %d, want 16", len(mac3))
	}
	if _, err := CBCMAC(key, gosdf.SM4_MAC, make([]byte, MaxCBCMACDataLen+1)); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("CBCMAC(>16KiB) error = %v, want SDR_INARGERR", err)
	}
	if _, err := CBCMACM3(key, gosdf.SM4_MAC, make([]byte, MaxCBCMACDataLen+1)); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("CBCMACM3(>16KiB) error = %v, want SDR_INARGERR", err)
	}
	if _, err := CBCMAC(nil, gosdf.SM4_MAC, data); !errors.Is(err, gosdf.SDR_INARGERR) {
		t.Errorf("CBCMAC(nil key) error = %v, want SDR_INARGERR", err)
	}
	if _, err := CBCMAC(key, gosdf.SGD_SM3, data); !errors.Is(err, gosdf.SDR_ALGNOTSUPPORT) {
		t.Errorf("CBCMAC(SGD_SM3) error = %v, want SDR_ALGNOTSUPPORT", err)
	}
}
