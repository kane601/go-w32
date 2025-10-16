package wutil

import (
	"fmt"
	"strconv"
	"strings"
)

type PNPUtilDevice struct {
	InstanceID      string                  `json:"instanceID"`
	Vid             int                     `json:"vid"`
	Pid             int                     `json:"pid"`
	HardID          string                  `json:"hardID"`
	DeviceDesc      string                  `json:"deviceDesc"`
	ClassName       string                  `json:"className"`
	ClassGUID       string                  `json:"classGUID"`
	MfgName         string                  `json:"mfgName"`
	Status          string                  `json:"status"`
	ProblemCode     string                  `json:"problemCode"`
	ProblemStatus   uint64                  `json:"problemStatus"`
	DriverInf       string                  `json:"driverInf"`
	MatchingDrivers []PNPUtilMatchingDriver `json:"matchingDrivers"`
}

type PNPUtilMatchingDriver struct {
	DriverName       string `json:"driverName"`
	OriginalName     string `json:"originalName"`
	ProviderName     string `json:"providerName"`
	ClassName        string `json:"className"`
	ClassGUID        string `json:"classGUID"`
	DriverVersion    string `json:"driverVersion"`
	MatchingDeviceID string `json:"matchingDeviceID"`
	DriverRank       string `json:"driverRank"`
	DriverStatus     string `json:"driverStatus"`
}

func PnpUtilEnumProblemDevice(filterVid, filterPid int) (devs []PNPUtilDevice, err error) {
	return PnpUtilEnumDevice(filterVid, filterPid, "/problem", "/ids")
}

func RemoveProblemDevice(filterVid, filterPid int) (needReboot bool) {
	devs, err := PnpUtilEnumProblemDevice(filterVid, filterPid)
	if err != nil {
		return
	}
	return RemoveDeviceAndDriver(devs)
}

func RemoveDeviceAndDriver(devs []PNPUtilDevice) (needReboot bool) {
	for _, dev := range devs {
		//delete driver
		if dev.DriverInf != "" {
			by, err := SysNativeEnglishCmd("pnputil",
				append([]string{"/delete-driver"}, dev.DriverInf, "/uninstall", "/force")...).Output()
			if !strings.Contains(string(by), "successfully") {
				fmt.Println("delete driver fail:", err)
				fmt.Println(string(by))
			}
		}

		//remove device
		if dev.InstanceID != "" {
			by, err := SysNativeEnglishCmd("pnputil",
				append([]string{"/remove-device"}, dev.InstanceID)...).Output()
			if !strings.Contains(string(by), "successfully") && !strings.Contains(string(by), "reboot") {
				fmt.Println("remove device:", err)
				fmt.Println(string(by))
			}
			if strings.Contains(string(by), "reboot") {
				needReboot = true
			}
		}
	}
	return
}

func RemoveDriver(devs []PNPUtilDevice) {
	for _, dev := range devs {
		//delete driver
		if dev.DriverInf != "" {
			by, err := SysNativeEnglishCmd("pnputil",
				append([]string{"/delete-driver"}, dev.DriverInf, "/uninstall", "/force")...).Output()
			if !strings.Contains(string(by), "successfully") {
				fmt.Println("delete driver fail:", err)
				fmt.Println(string(by))
			}
		}
	}
}

func PnpUtilEnumDevice(filterVid, filterPid int, args ...string) (devs []PNPUtilDevice, err error) {
	by, err := SysNativeEnglishCmd("pnputil",
		append([]string{"/enum-devices"}, args...)...).Output()
	if len(by) == 0 {
		if err == nil {
			err = fmt.Errorf("SysNativeEnglishCmd output empty")
		}
		return
	}

	data := strings.ReplaceAll(string(by), "\r\n", "\n")
	//for Matching Drivers sub item
	//data = strings.ReplaceAll(data, "\n\n    ", "\n    New SubItem:\n    ")

	for _, item := range strings.Split(data, "\n\n") {
		dev := parsePnpUtilDevice(item)
		if dev.InstanceID == "" {
			continue
		}
		if filterPid != 0 && dev.Pid != filterPid {
			continue
		}
		if filterVid != 0 && dev.Vid != filterVid {
			continue
		}
		devs = append(devs, dev)
	}
	if len(devs) != 0 && err != nil {
		err = nil
	}
	return
}

func parsePnpUtilDevice(item string) (dev PNPUtilDevice) {
	parseItemKVLine(item, func(k, v string) {
		switch k {
		case "Instance ID":
			dev.InstanceID = v
			if dev.Vid == 0 || dev.Pid == 0 {
				dev.Vid, dev.Pid = parseVIDPID(v)
			}
		case "Device Description":
			dev.DeviceDesc = v
		case "Class Name":
			dev.ClassName = v
		case "Class GUID":
			dev.ClassGUID = v
		case "Manufacturer Name":
			dev.MfgName = v
		case "Status":
			dev.Status = v
		case "Problem Code":
			dev.ProblemCode = v
		case "Problem Status":
			dev.ProblemStatus, _ = strconv.ParseUint(v, 0, 63)
		case "Driver Name":
			dev.DriverInf = v
		case "Hardware IDs":
			dev.HardID = v
			if vid, pid := parseVIDPID(v); vid != 0 && pid != 0 {
				dev.Vid, dev.Pid = vid, pid
			}
		case "Matching Drivers":
			dev.MatchingDrivers = parsePnpUtilMatchingDrivers(item[strings.Index(item, "Matching Drivers"):])
		}
	})
	return
}

func parsePnpUtilMatchingDrivers(item string) (drivers []PNPUtilMatchingDriver) {
	var driver PNPUtilMatchingDriver
	parseItemKVLine(item, func(k, v string) {
		switch k {
		case "Driver Name":
			driver.DriverName = v
		case "Provider Name":
			driver.ProviderName = v
		case "Class Name":
			driver.ClassName = v
		case "Class GUID":
			driver.ClassGUID = v
		case "Driver Version":
			driver.DriverVersion = v
		case "Matching Device ID":
			driver.MatchingDeviceID = v
		case "Driver Rank":
			driver.DriverRank = v
		case "Driver Status":
			driver.DriverStatus = v
		case "New SubItem":
			if driver.DriverName != "" {
				drivers = append(drivers, driver)
			}
			driver = PNPUtilMatchingDriver{}
		}
	})
	if driver.DriverName != "" {
		drivers = append(drivers, driver)
	}
	return
}

func parseItemKVLine(item string, cb func(k, v string)) {
	for _, info := range strings.Split(item, "\n") {
		i := strings.Index(info, ":")
		if i == -1 {
			continue
		}
		k := strings.TrimSpace(info[:i])
		v := ""
		if i != len(info)-1 {
			v = strings.TrimSpace(info[i+1:])
		}
		cb(k, v)
	}
}
