package w32

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

var _Debug = false

func SetDebug(b bool) {
	_Debug = b
}

//AbsPath 绝对路径
func AbsPath(path string) string {
	return AbsJoinPath(path)
}

//AbsJoinPath 拼接路径
func AbsJoinPath(paths ...string) string {
	if 0 == len(paths) {
		return ""
	}
	abs, err := filepath.Abs(paths[0])
	if err != nil {
		if strings.HasPrefix(paths[0], "./") || strings.HasPrefix(paths[0], ".\\") {
			return "./" + filepath.Join(paths...)
		}
	}
	paths[0] = abs
	return filepath.Join(paths...)
}

//IsExist 文件是否存在
func IsExist(path string) bool {
	if 0 == len(path) {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

//IsHightWin10 ...
func IsHightWin10() bool {
	major, _, _ := RtlGetNtVersionNumbers()
	return major >= 10
}

type LazyDlls struct {
	dlls []*syscall.LazyDLL
}

func NewLazyDlls(dllNames ...string) *LazyDlls {
	dlls := []*syscall.LazyDLL{}
	for _, n := range dllNames {
		dlls = append(dlls, syscall.NewLazyDLL(n))
	}
	return &LazyDlls{
		dlls: dlls,
	}
}

func (ll *LazyDlls) NewProc(name string) *LazyDllsProc {
	return &LazyDllsProc{
		Name: name,
		ll:   ll,
	}
}

type LazyDllsProc struct {
	mu   sync.Mutex
	ll   *LazyDlls
	proc *syscall.LazyProc
	Name string
}

func (p *LazyDllsProc) Call(a ...uintptr) (uintptr, uintptr, error) {
	p.Find()
	return p.proc.Call(a...)
}

func (p *LazyDllsProc) Find() (err error) {
	if atomic.LoadPointer((*unsafe.Pointer)(unsafe.Pointer(&p.proc))) == nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.proc == nil {
			var proc *syscall.LazyProc
			for _, d := range p.ll.dlls {
				proc = d.NewProc(p.Name)
				if proc.Find() == nil {
					break
				}
			}
			if proc == nil {
				proc = p.ll.dlls[0].NewProc(p.Name)
			}
			atomic.StorePointer((*unsafe.Pointer)(unsafe.Pointer(&p.proc)), unsafe.Pointer(proc))
		}
	}
	return nil
}
