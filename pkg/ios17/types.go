package ios17

// TunnelInfo describes how to reach the device over an embedded userspace tunnel.
type TunnelInfo struct {
	Address          string
	RsdPort          int
	Udid             string
	UserspaceTUN     bool
	UserspaceTUNPort int
}
