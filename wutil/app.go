package wutil

import (
	"strings"

	"github.com/kane601/go-w32"
)

type AppInfo struct {
	DisplayVersion  string
	InstallLocation string
}

// LoadAppList ...
func LoadAppList() (ret map[string]AppInfo) {
	ret = make(map[string]AppInfo, 0)
	_load := func(mask uint32) {
		hUnistall := w32.RegOpenKeyEx(w32.HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", mask)
		if hUnistall != 0 {
			defer w32.RegCloseKey(hUnistall)
		}

		for i := 0; ; i++ {
			name := w32.RegEnumKeyEx(hUnistall, uint32(i))
			if len(name) == 0 {
				break
			}

			packageName := name
			if strings.HasPrefix(packageName, "{") && strings.HasSuffix(packageName, "}") {
				packageName = ""
			}

			_, wzBuff := w32.RegGetRaw(hUnistall, name, "DisplayName", 0, w32.RRF_RT_ANY)
			if len(wzBuff) != 0 {
				packageName = w32.UTF16ByteToString(wzBuff)
			}

			installLocation := ""
			_, wzBuff = w32.RegGetRaw(hUnistall, name, "InstallLocation", 0, w32.RRF_RT_ANY)
			if len(wzBuff) != 0 {
				installLocation = w32.UTF16ByteToString(wzBuff)
			}
			if len(packageName) == 0 {
				continue
			}

			displayVersion := ""
			_, wzBuff = w32.RegGetRaw(hUnistall, name, "DisplayVersion", 0, w32.RRF_RT_ANY)
			if len(wzBuff) != 0 {
				displayVersion = w32.UTF16ByteToString(wzBuff)
			}
			ret[packageName] = AppInfo{
				DisplayVersion:  displayVersion,
				InstallLocation: installLocation,
			}
		}
	}

	_load(w32.KEY_READ)

	if w32.GetSysBit() == 32 {
		return
	}

	if w32.GetAppBit() == 32 {
		_load(w32.KEY_READ | w32.KEY_WOW64_64KEY)
	} else {
		_load(w32.KEY_READ | w32.KEY_WOW64_32KEY)
	}
	return
}

// IsInstalled ..
func IsInstalled(name string) bool {
	apps := LoadAppList()
	name = strings.ToLower(name)
	for k := range apps {
		k = strings.ToLower(k)
		if -1 != strings.Index(k, name) {
			return true
		}
	}
	return false
}
