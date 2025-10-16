package wutil

import (
	"bufio"
	"strings"
)

func readEntryLine(r *bufio.Reader, skipEmpty bool) (line string, err error) {
	data := []byte{}
	for {
		b, e := r.ReadByte()
		if e != nil {
			err = e
			return
		}
		if b == '\n' || b == '\r' {
			line = string(data)
			if skipEmpty {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
			}
			return
		} else {
			data = append(data, b)
		}
	}
}

func splitString(line, sep string) (ret []string) {
	ss := strings.Split(line, sep)
	for _, s := range ss {
		s = strings.TrimSpace(s)
		if len(s) != 0 {
			ret = append(ret, s)
		}
	}
	return
}
