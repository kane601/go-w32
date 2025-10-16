// Copyright 2010-2012 The W32 Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package w32

import (
	"fmt"
	"unsafe"
)

var (
	modpsapi = NewLazyDlls("psapi.dll", "kernel32.dll")

	procEnumProcesses           = modpsapi.NewProc("EnumProcesses")
	procGetProcessImageFileName = modpsapi.NewProc("GetProcessImageFileNameW")

	procEnumDeviceDrivers       = modpsapi.NewProc("EnumDeviceDrivers")        //Psapi
	procGetDeviceDriverBaseName = modpsapi.NewProc("GetDeviceDriverBaseNameW") //Psapi
)

func GetDeviceDriverBaseName(driver uintptr) (name string, err error) {

	/*
		[in] LPVOID ImageBase,
		[out]	LPWSTR  lpFilename,
		[in] DWORD  nSize
	*/
	buf := [1024]byte{}
	ret, _, err := procGetDeviceDriverBaseName.Call(
		driver,
		SpliceToPtr(buf[:]),
		uintptr(len(buf)/2),
	)
	if ret > 0 {
		err = nil
		name = UTF16ByteToString(buf[:])
	}
	return
}

func EnumDeviceDrivers() (dirvers []uintptr, err error) {
	/*
			[out] LPVOID  *lpImageBase,
		  [in]  DWORD   cb,
		  [out] LPDWORD lpcbNeeded
	*/
	buf := [1024 * 1024]uintptr{}

	var cbNeeded DWORD
	ret, _, err := procEnumDeviceDrivers.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Sizeof(buf)),
		uintptr(unsafe.Pointer(&cbNeeded)),
	)
	if ret != 0 && err == nil {
		err = fmt.Errorf("EnumDeviceDrivers fail")
	}
	if ret != 0 {
		err = nil
		size := int(cbNeeded) / int(unsafe.Sizeof(buf[0]))
		dirvers = buf[:size]
	}
	return
}

func GetProcessImageFileName(hProcess HANDLE) string {
	var buff [MAX_PATH]uint16
	r, _, _ := procGetProcessImageFileName.Call(uintptr(hProcess), uintptr(Utf16SpliceToPtr(buff[:])), uintptr(MAX_PATH))
	if r == 0 {
		return ""
	}
	return UTF16SpliceToString(buff[:])
}

func EnumProcesses(processIds []uint32, cb uint32, bytesReturned *uint32) bool {
	ret, _, _ := procEnumProcesses.Call(
		uintptr(unsafe.Pointer(&processIds[0])),
		uintptr(cb),
		uintptr(unsafe.Pointer(bytesReturned)))

	return ret != 0
}
