package w32

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"
)

var (
	moddifxapi = syscall.NewLazyDLL("DIFxAPI.dll")

	procDriverPackageUninstall = moddifxapi.NewProc("DriverPackageUninstallW")
)

const (
	DRIVER_PACKAGE_FORCE        = 0x00000004
	DRIVER_PACKAGE_DELETE_FILES = 0x00000020
	DRIVER_PACKAGE_SILENT       = 0x00000002
)

func DriverPackageUninstall(infPath string, flags DWORD) (needReboot bool, err error) {
	/*
		 _In_PCTSTR DriverPackageInfPath,
		_In_DWORD Flags,
		_In_opt_PCINSTALLERINFO_W pInstallerInfo,
		_Out_BOOL *pNeedReboot
	*/
	infPath = strings.ReplaceAll(infPath, "/", "\\")
	var needRebootBool BOOL
	ret, _, lastErr := procDriverPackageUninstall.Call(StringToUTF16Ptr(infPath), uintptr(flags), 0, uintptr(unsafe.Pointer(&needRebootBool)))
	needReboot = needRebootBool == 1
	if ret == 0 {
		return
	}
	err = lastErr
	if err == nil {
		err = fmt.Errorf("DriverPackageUninstall error code:%d", ret)
	}
	return
}
