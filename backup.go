package shudun

import (
	"math"

	"github.com/jeffrey1205/gosdf"
)

const (
	backupInitialBuf = 2 << 20 // 与厂商 managetool 初始分配一致
	backupMaxBuf     = 64 << 20
)

// BackupKeyData 备份密钥数据(需管理态/无访态).
// 返回厂商原始备份字节流(可与厂商 managetool 生成的 keybk 文件互操作).
// 初始缓冲 2MiB,遇到 SDR_NOBUFFER 自动倍增重试(上限 64MiB).
func (d *Device) BackupKeyData() ([]byte, error) {
	const op = "SD_BackupKeyData"
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return nil, err
	}
	size := backupInitialBuf
	for {
		buf := make([]byte, size)
		n := uint32(size)
		rv := nativeBackupKeyData(fn, dev, buf, &n)
		if rv == 0 {
			if uint64(n) > uint64(len(buf)) {
				return nil, rvErr(op, gosdf.SDR_OUTARGERR)
			}
			return buf[:n], nil
		}
		if rv == gosdf.SDR_NOBUFFER && size < backupMaxBuf {
			size *= 2
			if size > backupMaxBuf {
				size = backupMaxBuf
			}
			continue
		}
		return nil, rvErr(op, rv)
	}
}

// RecoveryKeyData 恢复密钥数据(需管理态/无访态,且卡内不存在待恢复的密钥).
// data 为 BackupKeyData/managetool keybk 的原始字节流.
func (d *Device) RecoveryKeyData(data []byte) error {
	const op = "SD_RecoveryKeyData"
	if len(data) == 0 || uint64(len(data)) > math.MaxUint32 {
		return argErr(op)
	}
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return err
	}
	if rv := nativeRecoveryKeyData(fn, dev, data); rv != 0 {
		return rvErr(op, rv)
	}
	return nil
}
