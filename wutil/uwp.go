package wutil

import (
	"bufio"
	"fmt"
	"os/exec"
	"strings"

	"github.com/kane601/go-w32"
)

// UwpAppDesc ...
type UwpAppDesc struct {
	WorkDir     string
	Name        string
	DisplayName string
	PackageName string
	Version     string
}

// LoadUWPDesc ...
func LoadUWPDesc(name string) (bret bool, desc UwpAppDesc) {
	bret, desc = LoadUWPDescFromReg(name)
	if bret {
		return
	}
	bret, desc = LoadUWPDescFromPowerShell(name)
	return
}

func LoadUWPDescFromReg(name string) (bool, UwpAppDesc) {
	if len(name) == 0 || !w32.IsHightWin10() {
		return false, UwpAppDesc{}
	}

	_load := func(flag uint32) (bRet bool, desc UwpAppDesc) {
		hPackages := w32.RegOpenKeyEx(w32.HKEY_CURRENT_USER, "SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages", w32.KEY_READ|flag)
		if hPackages == 0 {
			return
		}
		defer w32.RegCloseKey(hPackages)
		keyName := ""
		for dwIndex := 0; ; dwIndex++ {
			keyName = w32.RegEnumKeyEx(hPackages, uint32(dwIndex))
			if len(keyName) == 0 {
				break
			}
			if !strings.Contains(keyName, name) {
				continue
			}
			break
		}
		if len(keyName) == 0 {
			return
		}

		_, wzBuff := w32.RegGetRaw(hPackages, keyName, "PackageID", 0, w32.RRF_RT_ANY)
		if len(wzBuff) > 0 {
			desc.PackageName = w32.UTF16ByteToString(wzBuff)
		} else {
			desc.PackageName = keyName
		}

		_, wzBuff = w32.RegGetRaw(hPackages, keyName, "DisplayName", 0, w32.RRF_RT_ANY)
		if len(wzBuff) > 0 {
			desc.DisplayName = w32.UTF16ByteToString(wzBuff)
			desc.Name = desc.DisplayName
		}

		_, wzBuff = w32.RegGetRaw(hPackages, keyName, "PackageRootFolder", 0, w32.RRF_RT_ANY)
		if len(wzBuff) > 0 {
			desc.WorkDir = w32.UTF16ByteToString(wzBuff)
		} else {
			return
		}
		bRet = true
		return
	}

	r, v := _load(0)
	if w32.GetSysBit() == 32 {
		return r, v
	}
	if w32.GetAppBit() == 32 {
		return _load(w32.KEY_WOW64_64KEY)
	}
	return _load(w32.KEY_WOW64_32KEY)
}

func LoadUWPDescFromPowerShell(name string) (bRet bool, desc UwpAppDesc) {
	if len(name) == 0 || !w32.IsHightWin10() {
		fmt.Println("IsHightWin10:false")
		return
	}

	p, err := exec.LookPath("powershell")
	if err != nil {
		fmt.Println(err)
		return
	}

	cmd := exec.Command(p, "Get-AppxPackage", "-Name", name)
	_r, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Println(err)
		return
	}

	defer _r.Close()
	r := bufio.NewReader(_r)
	if err != nil {
		return
	}

	_keyValue := func(line, k string) (bool, string) {
		if strings.HasPrefix(line, k) {
			kv := strings.SplitN(line, ":", 2)
			if len(kv) == 0 {
				return false, ""
			}
			return true, strings.TrimSpace(kv[1])
		}
		return false, ""
	}
	cmd.Start()
	for {
		lined, _, e := r.ReadLine()
		if e != nil {
			break
		}
		line := strings.TrimSpace(string(lined))
		if strings.Contains(line, "CommandNotFoundException") {
			err = fmt.Errorf("not found Get-AppxPackage cmd")
			return
		}
		ok, v := _keyValue(line, "PackageFullName")
		if ok {
			desc.PackageName = v
			continue
		}
		ok, v = _keyValue(line, "InstallLocation")
		if ok {
			desc.WorkDir = v
			continue
		}
		ok, v = _keyValue(line, "Name")
		if ok {
			desc.DisplayName = v
			desc.Name = v
			continue
		}
		ok, v = _keyValue(line, "Version")
		if ok {
			desc.Version = v
			continue
		}
	}
	err = cmd.Wait()
	if err == nil && len(desc.WorkDir) > 0 {
		bRet = true
	}
	return
}
