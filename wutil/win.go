package wutil

import (
	"regexp"

	"github.com/kane601/go-w32"
)

func IsWindowExist(title, className *regexp.Regexp, withToJudge, heightToJudge int32) bool {
	exist := false
	w32.EnumChildWindows(0, func(h w32.HWND, l w32.LPARAM) w32.LRESULT {
		if title != nil {
			if !title.MatchString(w32.GetWindowText(h)) {
				return w32.LRESULT(1)
			}
		}
		if className != nil {
			if !className.MatchString(w32.GetClassName(h)) {
				return w32.LRESULT(1)
			}
		}

		var placement w32.WINDOWPLACEMENT
		w32.GetWindowPlacement(h, &placement)
		width := placement.RcNormalPosition.Right - placement.RcNormalPosition.Left
		height := placement.RcNormalPosition.Bottom - placement.RcNormalPosition.Top
		if width < withToJudge || height < heightToJudge {
			return w32.LRESULT(1)
		}
		exist = true
		return w32.LRESULT(0)
	}, 0)
	return exist
}

func ForegroundWindow(title, className *regexp.Regexp, withToJudge, heightToJudge int32) bool {
	success := false
	w32.EnumChildWindows(0, func(h w32.HWND, l w32.LPARAM) w32.LRESULT {
		if title != nil {
			if !title.MatchString(w32.GetWindowText(h)) {
				return w32.LRESULT(1)
			}
		}
		if className != nil {
			if !className.MatchString(w32.GetClassName(h)) {
				return w32.LRESULT(1)
			}
		}

		var placement w32.WINDOWPLACEMENT
		w32.GetWindowPlacement(h, &placement)
		width := placement.RcNormalPosition.Right - placement.RcNormalPosition.Left
		height := placement.RcNormalPosition.Bottom - placement.RcNormalPosition.Top
		if width < withToJudge || height < heightToJudge {
			return w32.LRESULT(1)
		}

		if placement.ShowCmd == w32.SW_SHOWMINIMIZED || placement.ShowCmd == w32.SW_MINIMIZE || placement.ShowCmd == w32.SW_HIDE {
			w32.ShowWindow(h, w32.SW_RESTORE)
		}
		success = w32.SetForegroundWindow(h)
		return w32.LRESULT(0)
	}, 0)
	return success
}
