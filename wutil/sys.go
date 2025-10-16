package wutil

import (
	"fmt"
	"io/ioutil"
	"os/exec"
	"strings"

	"github.com/duke-git/lancet/v2/slice"
	"github.com/kane601/go-w32"
	"golang.org/x/sys/windows"
)

// IsHighWin7Sp1 ...
func IsHighWin7Sp1() bool {
	dwMajorVersion, dwMinorVersion, dwBuild := w32.GetSystemVersion()

	if dwMajorVersion > 6 {
		return true
	} else if dwMajorVersion == 6 && dwMinorVersion > 1 {
		return true
	} else if dwMajorVersion == 6 && dwMinorVersion == 1 && dwBuild > 7600 {
		return true
	}
	return false
}

func IsSystemTimezoneChina() bool {
	return strings.Contains(strings.ToLower(GetSystemTimezoneName()), "china")
}
func IsSystemRegionChina() bool {
	return GetSystemRegionCode() == "45"
}

func GetSystemTimezoneName() string {
	return w32.RegGetString(w32.HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\TimeZoneInformation", "TimeZoneKeyName")
}

func GetSystemRegionName() string {
	return w32.RegGetString(w32.HKEY_CURRENT_USER, "Control Panel\\International\\Geo", "Name")
}

func GetSystemRegionCode() string {
	return w32.RegGetString(w32.HKEY_CURRENT_USER, "Control Panel\\International\\Geo", "Nation")
}

func SysNativeEnglishCmd(name string, args ...string) *exec.Cmd {
	cmdexe := "cmd"
	if _, e := exec.LookPath(name); e != nil && w32.GetSysBit() == 64 && w32.GetAppBit() == 32 {
		s, _ := windows.GetSystemDirectory()
		cmdexe = strings.ReplaceAll(s, "system32", "SysWOW64")
		cmdexe = strings.ReplaceAll(cmdexe, strings.ToUpper("system32"), "SysWOW64")
		cmdexe += `\cmd.exe`
		name = `%systemroot%\Sysnative\` + name
		if !strings.HasSuffix(strings.ToLower(name), ".exe") {
			name += ".exe"
		}
	}

	if _, find := slice.Find(args, func(_ int, s string) bool {
		return strings.Contains(s, "&")
	}); strings.Contains(name, "&") || find {
		return execByBat(cmdexe, name, args...)
	} else {
		args = append([]string{
			"/C", "chcp 437", "&", name,
		}, args...)
		return exec.Command(cmdexe, args...)
	}
}

func execByBat(cmd, name string, args ...string) *exec.Cmd {
	content := "chcp 437\r\n" + `"` + name + `" ` + strings.Join(slice.Map(args, func(i int, s string) string {
		return `"` + s + `"`
	}), " ")

	file, err := ioutil.TempFile("", "*.bat")
	if err != nil {
		fmt.Println(err)
		return exec.Command(name, args...)
	}
	file.WriteString(content)
	file.Close()

	p := file.Name()
	return exec.Command(cmd, "/C", p)
}
