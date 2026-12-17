package tunnel

import "log"

const logModule = "gidevice/ios17/tunnel"

func logf(format string, args ...interface{}) {
	log.Printf("["+logModule+"] "+format, args...)
}
