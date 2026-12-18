package shudun

const (
	kekIndexMin = 1
	kekIndexMax = 512

	// 查询密钥状态的输出缓冲:厂商接口无长度参数,小栈缓冲存在越界隐患,
	// 这里按最大索引数(会话密钥 4096)之上一档预留 8KiB.
	keyStatusBufSize = 8192
)

// 各密钥类型返回的字节数(每个索引 1 字节,索引从 1 开始).
var keyStatusLen = map[KeyType]int{
	KeyTypeSession: 4096,
	KeyTypeKEK:     512,
	KeyTypeINKey:   1024,
	KeyTypeSM2:     512,
	KeyTypeRSA:     256,
}

func checkKEKIndex(index uint32, op string) error {
	if index < kekIndexMin || index > kekIndexMax {
		return argErr(op)
	}
	return nil
}

// DeleteUserKeyPair 删除指定用户密钥对.
// 索引范围按文档:1~512 为 ECC/SM2(keyType=KeyTypeSM2),513~768 为 RSA(keyType=KeyTypeRSA).
// 需处于管理态或无访态.
func (d *Device) DeleteUserKeyPair(index uint32, keyType KeyType) error {
	const op = "SD_DeleteUserKeyPair"
	switch keyType {
	case KeyTypeSM2:
		if index < 1 || index > 512 {
			return argErr(op)
		}
	case KeyTypeRSA:
		if index < 513 || index > 768 {
			return argErr(op)
		}
	default:
		return argErr(op)
	}
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return err
	}
	if rv := nativeDeleteUserKeyPair(fn, dev, index, uint32(keyType)); rv != 0 {
		return rvErr(op, rv)
	}
	return nil
}

// DestroyINKey 删除指定内部密钥(索引 1~1024).需处于管理态或无访态.
func (d *Device) DestroyINKey(index uint32) error {
	const op = "SD_DestroyINKey"
	if index < 1 || index > 1024 {
		return argErr(op)
	}
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return err
	}
	if rv := nativeDestroyINKey(fn, dev, index); rv != 0 {
		return rvErr(op, rv)
	}
	return nil
}

// GenerateKEK 生成 KEK(索引 1~512,密钥位长仅 128 或 256).
// 需处于管理态(或无访态).
func (d *Device) GenerateKEK(index, bits uint32) error {
	const op = "SD_GenerateKEK"
	if err := checkKEKIndex(index, op); err != nil {
		return err
	}
	if bits != 128 && bits != 256 {
		return argErr(op)
	}
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return err
	}
	if rv := nativeGenerateKEK(fn, dev, index, bits); rv != 0 {
		return rvErr(op, rv)
	}
	return nil
}

// DeleteKEK 删除指定索引的 KEK(索引 1~512).需处于管理态(或无访态).
func (d *Device) DeleteKEK(index uint32) error {
	const op = "SD_DeleteKEK"
	if err := checkKEKIndex(index, op); err != nil {
		return err
	}
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return err
	}
	if rv := nativeDeleteKEK(fn, dev, index); rv != 0 {
		return rvErr(op, rv)
	}
	return nil
}

// GetKeyStatus 查询指定类型密钥的状态,返回按索引排列的原始字节数组
// (KEK 512、会话密钥 4096、INKEY 1024、SM2 512、RSA 256 字节).
// 编码见用户手册/接口文档(如 KEK: 字节值 N,长度 N*8 字节);原始内容原样返回.
// 管理态或工作态均可调用.
func (d *Device) GetKeyStatus(keyType KeyType) ([]byte, error) {
	const op = "SD_GetKeyStatus"
	n, ok := keyStatusLen[keyType]
	if !ok {
		return nil, argErr(op)
	}
	buf := make([]byte, keyStatusBufSize)
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return nil, err
	}
	if rv := nativeGetKeyStatus(fn, dev, uint32(keyType), buf); rv != 0 {
		return nil, rvErr(op, rv)
	}
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, nil
}

// GetKeyNum 查询各类密钥数量.
func (d *Device) GetKeyNum() (KeyNum, error) {
	const op = "SD_GetKeyNum"
	dev, fn, err := d.devAndFn(op)
	if err != nil {
		return KeyNum{}, err
	}
	num, rv := nativeGetKeyNum(fn, dev)
	if rv != 0 {
		return KeyNum{}, rvErr(op, rv)
	}
	return num, nil
}
