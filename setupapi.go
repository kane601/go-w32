package w32

import (
	"syscall"
	"unsafe"
)

var (
	modsetupapi = syscall.NewLazyDLL("Setupapi.dll")

	procSetupCopyOEMInf = modsetupapi.NewProc("SetupCopyOEMInfW")
)

const (
	SPOST_NONE = 0
	SPOST_PATH = 1
	SPOST_URL  = 2
	SPOST_MAX  = 3
)

func SetupCopyOEMInf(
	wzSourceInfFileName string,
	wzOEMSourceMediaLocation string,
	oemSourceMediaType DWORD,
	copyStyle DWORD,
	wzDestinationInfFileName uintptr,
	sestinationInfFileNameSize DWORD,
	requiredSize *DWORD,
	wzDestinationInfFileNameComponent *uintptr,
) error {
	ret, _, err := procSetupCopyOEMInf.Call(
		StringToUTF16Ptr(wzSourceInfFileName),
		StringToUTF16Ptr(wzOEMSourceMediaLocation),
		uintptr(oemSourceMediaType),
		uintptr(copyStyle),
		wzDestinationInfFileName,
		uintptr(sestinationInfFileNameSize),
		uintptr(unsafe.Pointer(requiredSize)),
		uintptr(unsafe.Pointer(wzDestinationInfFileNameComponent)),
	)
	if ret == 1 {
		return nil
	}
	return err
}
