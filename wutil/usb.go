package wutil

import (
	"fmt"
	"strconv"
	"strings"
	"unsafe"

	"github.com/kane601/go-w32"
	"golang.org/x/sys/windows"
)

type USBDriverInfo struct {
	Description   string `json:"description"`
	ProviderName  string `json:"providerName"`
	MfgName       string `json:"mfgName"`
	DriverVersion uint64 `json:"driverVersion"`
}

type USBDeviceDesc struct {
	Vid           int      `json:"vid"`
	Pid           int      `json:"pid"`
	DeviceID      string   `json:"deviceID"`
	HardID        []string `json:"hardID"`
	Driver        string   `json:"driver"`
	Service       string   `json:"service"`
	DeviceDesc    string   `json:"deviceDesc"`
	FriendlyName  string   `json:"friendlyName"`
	EnumaName     string   `json:"enumaName"`
	Mfg           string   `json:"mfg"`
	Status        uint32   `json:"status"`
	ProblemNumber uint32   `json:"problemNumber"`
	NeedReboot    bool     `json:"needReboot"`
}

func CurrentUSBDevicesListForRange(filterVid, filterPidLow, filterUp int) (devices []USBDeviceDesc) {
	for _, d := range CurrentUSBDevicesList(filterVid, 0) {
		if d.Pid >= filterPidLow && d.Pid <= filterUp {
			devices = append(devices, d)
		}
	}
	return
}

func CurrentUSBDevicesList(filterVid, filterPid int) (devices []USBDeviceDesc) {
	deviceInfoSet, err := windows.SetupDiGetClassDevsEx(nil, "USB", 0, windows.DIGCF_ALLCLASSES|windows.DIGCF_PRESENT, 0, "")
	if err != nil {
		fmt.Println(err)
		return
	}

	_registryProperty := func(deviceInfoData *windows.DevInfoData, nm windows.SPDRP) (pro string) {
		property, err := deviceInfoSet.DeviceRegistryProperty(deviceInfoData, nm)
		if err != nil {
			return
		}
		if property == nil {
			return
		}
		pro, ok := property.(string)
		if !ok {
			if arr, ok := property.([]string); ok {
				for _, a := range arr {
					if pro == "" {
						pro = a
					} else {
						pro += "_split_" + a
					}

				}
			}
		}
		return
	}

	for i := 0; ; i++ {
		deviceInfoData, err := deviceInfoSet.EnumDeviceInfo(i)
		if err != nil {
			break
		}
		hardID := _registryProperty(deviceInfoData, windows.SPDRP_HARDWAREID)
		if hardID == "" {
			break
		}
		vid, pid := parseVIDPID(hardID)
		if vid == 0 && pid == 0 {
			continue
		}
		if filterVid != 0 && filterVid != vid {
			continue
		}
		if filterPid != 0 && filterPid != pid {
			continue
		}

		status, problemNumber, _ := w32.CM_Get_DevNode_Status(deviceInfoData.DevInst)

		oneInfo := USBDeviceDesc{
			HardID:        strings.Split(hardID, "_split_"),
			Vid:           vid,
			Pid:           pid,
			Driver:        _registryProperty(deviceInfoData, windows.SPDRP_DRIVER),
			Service:       _registryProperty(deviceInfoData, windows.SPDRP_SERVICE),
			DeviceDesc:    _registryProperty(deviceInfoData, windows.SPDRP_DEVICEDESC),
			FriendlyName:  _registryProperty(deviceInfoData, windows.SPDRP_FRIENDLYNAME),
			EnumaName:     _registryProperty(deviceInfoData, windows.SPDRP_ENUMERATOR_NAME),
			Mfg:           _registryProperty(deviceInfoData, windows.SPDRP_MFG),
			DeviceID:      w32.CM_Get_Device_IDW(deviceInfoData.DevInst),
			Status:        status,
			ProblemNumber: problemNumber,
			NeedReboot:    status&w32.DN_NEED_RESTART > 0,
		}
		//oneInfo.DriverInfos = getDriverInfoList(deviceInfoSet, deviceInfoData)

		devices = append(devices, oneInfo)
	}
	return
}

func getDriverInfoList(deviceInfoSet windows.DevInfo, deviceInfoData *windows.DevInfoData) (ret []USBDriverInfo) {
	err := windows.SetupDiBuildDriverInfoList(deviceInfoSet, deviceInfoData, windows.SPDIT_COMPATDRIVER)
	if err != nil {
		return
	}
	ret = make([]USBDriverInfo, 0)
	for i := 0; ; i++ {
		driverInfoData, err := windows.SetupDiEnumDriverInfo(deviceInfoSet, deviceInfoData, windows.SPDIT_COMPATDRIVER, i)
		if err != nil {
			break
		}
		ret = append(ret, USBDriverInfo{
			Description:   driverInfoData.Description(),
			ProviderName:  driverInfoData.ProviderName(),
			MfgName:       driverInfoData.MfgName(),
			DriverVersion: driverInfoData.DriverVersion,
		})
	}
	windows.SetupDiDestroyDriverInfoList(deviceInfoSet, deviceInfoData, windows.SPDIT_COMPATDRIVER)
	return
}

func InstallInf(inf string) error {
	inf = strings.ReplaceAll(inf, "/", "\\")
	return w32.SetupCopyOEMInf(
		inf,
		"",
		w32.SPOST_PATH,
		0,
		0,
		0,
		(*w32.DWORD)(unsafe.Pointer(uintptr(0))),
		(*uintptr)(unsafe.Pointer(uintptr(0))),
	)
}

func GetInstalledDrivers() (ret []string) {
	drs, err := w32.EnumDeviceDrivers()
	if err != nil {
		return
	}
	ret = make([]string, 0)
	for _, d := range drs {
		name, e := w32.GetDeviceDriverBaseName(d)
		if e == nil {
			ret = append(ret, name)
		}
	}
	return
}

func parseVIDPID(s string) (vid, pid int) {
	s = strings.ToUpper(s)

	_kv := func(k string) int {
		i := strings.Index(s, k)
		if i == -1 {
			return 0
		}
		v := ""
		for _, c := range s[i+len(k):] {
			if (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') {
				v += string(c)
				continue
			}
			break
		}
		val, err := strconv.ParseInt(v, 16, 31)
		if err == nil {
			return int(val)
		}
		return 0
	}
	vid = _kv("VID_")
	if vid == 0 {
		vid = _kv("VID")
	}
	pid = _kv("PID_")
	if pid == 0 {
		pid = _kv("PID")
	}
	return
}
