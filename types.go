package shudun

// 数盾 PCI-E 密码卡厂商管理/扩展接口的 Go 侧类型.
// DevStatus 数值:0=出厂态,1=初装态,2=就绪态,3=工作态,4=管理态,5=无访态,6=结束.

type DevStatus uint8

const (
	StatusFactory    DevStatus = 0
	StatusInitial    DevStatus = 1
	StatusReady      DevStatus = 2
	StatusWorking    DevStatus = 3
	StatusManagement DevStatus = 4
	StatusNoVisit    DevStatus = 5
	StatusEnd        DevStatus = 6
)

func (s DevStatus) String() string {
	switch s {
	case StatusFactory:
		return "Factory"
	case StatusInitial:
		return "Initial"
	case StatusReady:
		return "Ready"
	case StatusWorking:
		return "Working"
	case StatusManagement:
		return "Management"
	case StatusNoVisit:
		return "NoVisit"
	case StatusEnd:
		return "End"
	default:
		return "Unknown"
	}
}

// Role 对应厂商 SD_HostUserLogin/SD_HostChangeUserPin 的 usertype.
type Role uint32

const (
	RoleAdmin    Role = 1 // ROLE_ADMIN_TYPE, 管理员
	RoleOperator Role = 2 // ROLE_OPER_TYPE, 操作员
)

// KeyType 对应厂商 SD_GetKeyStatus 的 keytype.
// 注意厂商头文件函数注释曾把 2/3/4/5 写反,此处按头文件宏定义与 PDF 3.9.9 一致.
type KeyType uint32

const (
	KeyTypeSession KeyType = 1 // 会话密钥
	KeyTypeKEK     KeyType = 2 // KEK 密钥
	KeyTypeINKey   KeyType = 3 // INKEY 内部密钥
	KeyTypeSM2     KeyType = 4 // ECC/SM2 密钥
	KeyTypeRSA     KeyType = 5 // RSA 密钥
)

// Ukey 角色标志(UKEYSTATE.UkeyFlag).
const (
	UkeyFlagBlank  uint8 = 0x00 // 空白
	UkeyFlagAdmin1 uint8 = 0x01 // 管理员 1
	UkeyFlagAdmin2 uint8 = 0x02 // 管理员 2
	UkeyFlagAdmin3 uint8 = 0x03 // 管理员 3
	UkeyFlagOper1  uint8 = 0x04 // 操作员 1 .. 0x0a 操作员 7
)

// UkeyInfo 对应 UKEYSTATE.
type UkeyInfo struct {
	Serial string
	Flag   uint8
	Name   string
}

// IsAdmin 报告 Ukey 是否为管理员角色(0x01~0x03).
func (u UkeyInfo) IsAdmin() bool { return u.Flag >= UkeyFlagAdmin1 && u.Flag <= UkeyFlagAdmin3 }

// IsOperator 报告 Ukey 是否为操作员角色(0x04~0x0a).
func (u UkeyInfo) IsOperator() bool { return u.Flag >= UkeyFlagOper1 && u.Flag <= 0x0a }

// AdminCredential 管理员 Ukey 序列号 + 口令.
type AdminCredential struct {
	Serial   string
	Password []byte
}

// KeyNum 对应 KEYNUM 密钥对数量.
type KeyNum struct {
	ECC     int
	RSA1024 int
	RSA2048 int
	KEK     int
	INKey   int
	Session int
}

// DeviceAllStatus 对应 DEVICEALLSTATUS.
type DeviceAllStatus struct {
	VisitState          uint8
	LogInStatus         uint8
	SuperAdminLogInFlag uint8
	AdminLogInNum       uint8
	AdminCreateNum      uint8
	OperCreateNum       uint8
	SuperAdminCreateNum uint8
}
