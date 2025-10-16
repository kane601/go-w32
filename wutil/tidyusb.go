package wutil

import (
	"strings"

	"github.com/duke-git/lancet/v2/slice"
	"github.com/kane601/go-w32"
)

func enumRegUSBInfo(ser string) (mfg, desc, name string) {
	usbHandle := w32.RegOpenKeyEx(w32.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\USB`, w32.KEY_READ)
	defer w32.CloseHandle(w32.HANDLE(usbHandle))

	_fill := func(devHandle w32.HKEY, k string, out *string, strick bool) {
		tmp := w32.RegGetString(devHandle, "", k)
		if strings.ContainsAny(tmp, "@,%;") {
			if *out != "" {
				return
			}
			if strick && strings.ContainsAny(tmp, "()") {
				return
			}
			i := strings.LastIndex(tmp, ";")
			if i != -1 && i != len(tmp)-1 {
				*out = tmp[i+1:]
			}
		} else {
			*out = tmp
		}
	}

	for _, k := range w32.RegEnumKeyNames(usbHandle, "") {
		devHandle := w32.RegOpenKeyEx(usbHandle, k+"\\"+ser, w32.KEY_READ)
		if devHandle == 0 {
			continue
		}

		_fill(devHandle, "Mfg", &mfg, true)
		_fill(devHandle, "DeviceDesc", &desc, false)
		_fill(devHandle, "FriendlyName", &name, false)
		w32.CloseHandle(w32.HANDLE(devHandle))
		if desc != "" && name != "" { //mfg != "" &&
			return
		}
	}
	return
}

func queryRealSerialNumber(devieID string) string {
	if devieID == "" {
		return ""
	}
	i := strings.LastIndex(devieID, "\\")
	if i == -1 {
		return ""
	}
	if strings.Contains(devieID[i+1:], "&") {
		return ""
	}

	for _, k := range w32.RegEnumKeyNames(w32.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\`+devieID[:i]) {
		if strings.HasSuffix(strings.ToLower(devieID), strings.ToLower(k)) {
			return k
		}
	}
	return ""
}

type TidyUSBDeviceDesc struct {
	SerialNumber string `json:"serialNumber"`
	Mfg          string `json:"mfg"`
	Name         string `json:"name"`
	Desc         string `json:"desc"`
	Pid          int    `json:"pid"`
	Vid          int    `json:"vid"`
}

func trimDeviceName(name string) string {

	k := "USB Composite Device"
	name = strings.TrimSpace(name)
	if len(name) != len(k) && strings.HasSuffix(name, k) {
		name = strings.TrimSpace(name[:strings.Index(name, k)])
	}
	return name
}

func queryOneUSBDeviceDesc(dev USBDeviceDesc, serialNumber string) (ret TidyUSBDeviceDesc) {
	defer func() {
		ret.Name = trimDeviceName(ret.Name)
	}()

	if strings.ContainsAny(dev.Mfg, "()") {
		dev.Mfg = ""
	}

	ret = TidyUSBDeviceDesc{
		SerialNumber: serialNumber,
		Pid:          dev.Pid,
		Vid:          dev.Vid,
		Name:         dev.FriendlyName,
		Desc:         dev.DeviceDesc,
		Mfg:          dev.Mfg,
	}
	if ret.Name != "" {
		return
	}

	usbHandle := w32.RegOpenKeyEx(w32.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\`+dev.DeviceID, w32.KEY_READ)
	defer w32.CloseHandle(w32.HANDLE(usbHandle))
	_get := func(k string) string {
		tmp := w32.RegGetString(usbHandle, "", k)
		if strings.ContainsAny(tmp, "@,%;()") {
			i := strings.LastIndex(tmp, ";")
			if i != -1 && i != len(tmp)-1 {
				return tmp[i+1:]
			}
		}
		return tmp
	}
	ret.Name = _get("FriendlyName")
	ret.Mfg = _get("Mfg")
	return
}

func mergeQueryTidyUSBDeviceDesc(devs []USBDeviceDesc, serialNumber string) (ret TidyUSBDeviceDesc) {
	for _, dev := range devs {
		one := queryOneUSBDeviceDesc(dev, serialNumber)
		if one.Name != "" && one.Name != "MIDI function" {
			return one
		}
	}
	return TidyUSBDeviceDesc{}
}

func enumTidyUSBDeviceDesc(dev USBDeviceDesc, serialNumber string) (ret TidyUSBDeviceDesc) {
	defer func() {
		ret.Name = trimDeviceName(ret.Name)
	}()

	if strings.ContainsAny(dev.Mfg, "()") {
		dev.Mfg = ""
	}
	ret = TidyUSBDeviceDesc{
		SerialNumber: serialNumber,
		Pid:          dev.Pid,
		Vid:          dev.Vid,
		Name:         dev.FriendlyName,
		Desc:         dev.DeviceDesc,
		Mfg:          dev.Mfg,
	}
	if ret.Name == "" {
		qmfg, qdesc, qname := enumRegUSBInfo(serialNumber)
		ret.Name = qname
		if ret.Name == "" {
			ret.Name = qdesc
		}
		if ret.Name == "" {
			ret.Name = dev.DeviceDesc
		}
		if ret.Mfg == "" {
			ret.Mfg = qmfg
		}
	}
	return
}

func TidyCurrentUSBDeviceList(filterVid, filterPid int) (ret []TidyUSBDeviceDesc) {
	devs := CurrentUSBDevicesList(filterVid, filterPid)
	_foundParentDevs := func(parentIdPrefix string) (filterDevs []USBDeviceDesc) {
		filterDevs = slice.Filter(devs, func(_ int, item USBDeviceDesc) bool {
			node := item.DeviceID[strings.LastIndex(item.DeviceID, "\\")+1:]
			return strings.HasPrefix(strings.ToLower(node), strings.ToLower(parentIdPrefix))
		})
		return
	}

	for _, dev := range devs {
		serialNumber := queryRealSerialNumber(dev.DeviceID)
		if serialNumber == "" {
			continue
		}

		var one TidyUSBDeviceDesc
		parentIdPrefix := w32.RegGetString(w32.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Enum\`+dev.DeviceID, "ParentIdPrefix")
		if parentIdPrefix != "" {
			parentDevs := _foundParentDevs(parentIdPrefix)
			if len(parentDevs) != 0 {
				one = mergeQueryTidyUSBDeviceDesc(parentDevs, serialNumber)
			}
		}

		if one.Name == "" {
			one = enumTidyUSBDeviceDesc(dev, serialNumber)
		}
		if one.Name != "" {
			ret = append(ret, one)
		}
	}
	return
}
