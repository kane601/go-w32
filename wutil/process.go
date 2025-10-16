package wutil

import (
	"bufio"
	"bytes"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"github.com/kane601/go-w32"
)

func IsMutexExist(name string) bool {
	mutex, lastErr := w32.CreateMutex(nil, false, name)
	defer func() {
		if mutex != w32.HANDLE(0) {
			w32.CloseHandle(mutex)
		}
	}()
	errno := w32.ErrorNoToInt(lastErr)
	return w32.ERROR_ACCESS_DENIED == errno || w32.ERROR_ALREADY_EXISTS == errno
}

func GetListeningNetPortProcessID(port string) (ret []string) {
	by, _ := exec.Command("cmd", "/C", "netstat -ano | findstr "+port).Output()
	r := bufio.NewReader(bytes.NewBuffer(by))
	for {
		line, err := readEntryLine(r, true)
		if err != nil {
			break
		}
		arr := splitString(line, " ")
		if len(arr) == 5 && arr[3] == "LISTENING" {
			ret = append(ret, arr[4])
		}
	}
	return
}

func TerminateProcessListByPID(pids []string) (err error) {

	for _, pid := range pids {
		e := exec.Command("taskkill", "/f", "/pid", pid).Run()
		if err == nil && e != nil {
			err = e
		}
	}
	return
}

// IsProcessRuning ...
func IsProcessRuningAny(names ...string) (bret bool) {
	ProcessWalk(func(e32 w32.PROCESSENTRY32) bool {
		for _, name := range names {
			if !IsMatchProcess(name, e32) {
				continue
			}
			bret = true
			return false
		}
		return true
	})
	return
}

// GetProcessPID ...
func GetProcessPID(name string) (ret uint) {
	ProcessWalk(func(e32 w32.PROCESSENTRY32) bool {
		if IsMatchProcess(name, e32) {
			ret = uint(e32.Th32ProcessID)
			return false
		}
		return true
	})
	return
}

// StartAdminProcess UAC启动
func StartAdminProcess(path string, arg []string) (pid uint, handle w32.HANDLE) {
	path = strings.ReplaceAll(path, "/", "\\")
	para := ""
	if arg != nil {
		para = strings.Join(arg, " ")
	}

	var shExecInfo w32.SHELLEXECUTEINFOW
	shExecInfo.CbSize = w32.DWORD(unsafe.Sizeof(shExecInfo))
	shExecInfo.FMask = w32.SEE_MASK_NOCLOSEPROCESS
	shExecInfo.Hwnd = 0
	shExecInfo.LpVerb = syscall.StringToUTF16Ptr("runas")
	shExecInfo.LpFile = syscall.StringToUTF16Ptr(path)
	shExecInfo.LpParameters = syscall.StringToUTF16Ptr(para)
	shExecInfo.LpDirectory = nil
	shExecInfo.LpClass = nil
	shExecInfo.NShow = w32.SW_HIDE
	shExecInfo.HInstApp = 0
	if w32.ShellExecuteEx(&shExecInfo) {
		pid = w32.GetProcessId(shExecInfo.HProcess)
		handle = shExecInfo.HProcess
	}
	return
}

// StartTokenProcess ...
func StartTokenProcess(hPtoken w32.HANDLE, cmd string) (pid uint) {
	if 0 == hPtoken {
		return 0
	}

	var si w32.STARTUPINFOW
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = w32.STARTF_USESHOWWINDOW
	si.ShowWindow = w32.SW_HIDE
	var pi w32.PROCESS_INFORMATION
	if w32.CreateProcessWithToken(hPtoken, w32.LOGON_WITH_PROFILE, cmd, &si, &pi) {
		pid = w32.GetProcessId(pi.Process)
	}
	return
}

func TerminateProcessList(lstName []string) (fail []string) {
	nameSet := map[string]struct{}{}
	for _, name := range lstName {
		nameSet[name] = struct{}{}
	}

	ProcessWalk(func(e32 w32.PROCESSENTRY32) bool {
		if len(nameSet) == 0 {
			return false
		}
		for name := range nameSet {
			if !IsMatchProcess(name, e32) {
				continue
			}
			delete(nameSet, name)

			h := w32.OpenProcess(w32.PROCESS_TERMINATE, false, uintptr(e32.Th32ProcessID))
			if h == 0 {
				fail = append(fail, name)
				break
			}
			defer w32.CloseHandle(h)

			if w32.TerminateProcess(h, 0) == nil {
				break
			}
			fail = append(fail, name)
			break
		}
		return true
	})
	for name := range nameSet {
		fail = append(fail, name)
	}
	return
}

// ProcessWalk 遍历进程表
func ProcessWalk(fun func(w32.PROCESSENTRY32) bool) {
	hToolhelp := w32.CreateToolhelp32Snapshot(w32.TH32CS_SNAPPROCESS, 0)
	if 0 != hToolhelp {
		defer w32.CloseHandle(hToolhelp)
	}

	b, e32 := w32.Process32First(hToolhelp)
	if !b {
		return
	}
	if !fun(e32) {
		return
	}

	for b {
		b, e32 = w32.Process32Next(hToolhelp)
		if b && !fun(e32) {
			return
		}
	}
}

func IsMatchProcess(name string, e32 w32.PROCESSENTRY32) bool {
	exe := strings.ToLower(strings.ReplaceAll(w32.UTF16SpliceToString(e32.SzExeFile[:]), "/", "\\"))
	name = strings.ToLower(strings.ReplaceAll(name, "/", "\\"))

	if !strings.Contains(name, "\\") {
		return strings.HasSuffix(exe, name) || strings.HasSuffix(exe, name+".exe")
	}

	h := w32.OpenProcess(w32.PROCESS_QUERY_INFORMATION, false, uintptr(e32.Th32ProcessID))
	if h == 0 {
		return false
	}
	defer w32.CloseHandle(h)

	exe = strings.ReplaceAll(strings.ToLower(w32.QueryFullProcessImageName(h, 0)), "/", "\\")
	return exe == name || exe == name+".exe"
}

func GetPIDByParent(path string, ppid int) int {
	if path == "" && ppid <= 0 {
		return 0
	}
	ret := int(0)
	ProcessWalk(func(pro w32.PROCESSENTRY32) bool {
		if path != "" {
			if !IsMatchProcess(path, pro) {
				return true
			}
		}
		if ppid > 0 {
			if int(pro.Th32ParentProcessID) != ppid {
				return true
			}
		}
		ret = int(pro.Th32ProcessID)
		return false
	})
	return ret
}
