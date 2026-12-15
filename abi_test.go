package shudun

import "testing"

func TestABILayout(t *testing.T) {
	state, list, num, all := abiLayout()
	if state != 49 {
		t.Errorf("sizeof(UKEYSTATE) = %d, want 49", state)
	}
	if list != 490 {
		t.Errorf("sizeof(UKEYLIST) = %d, want 490", list)
	}
	if num != 12 {
		t.Errorf("sizeof(KEYNUM) = %d, want 12", num)
	}
	if all != 7 {
		t.Errorf("sizeof(DEVICEALLSTATUS) = %d, want 7", all)
	}
}
