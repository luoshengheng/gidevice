package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/sniffer"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Tunnel is an established userspace CoreDeviceProxy tunnel.
type Tunnel struct {
	Address          string
	RsdPort          int
	Udid             string
	UserspaceTUN     bool
	UserspaceTUNPort int
	UserspaceTUNHost string
	closer           func() error
}

func (t Tunnel) Close() error {
	if t.closer == nil {
		return nil
	}
	return t.closer()
}

type UserSpaceTUNInterface struct {
	nicID         tcpip.NICID
	EnableSniffer bool
	networkStack  *stack.Stack
	endpoint      *Endpoint
}

func (iface *UserSpaceTUNInterface) Init(mtu uint32, rwc io.ReadWriteCloser, ipAddr string, prefixLength int) error {
	parsedIP := net.ParseIP(ipAddr)
	if parsedIP == nil {
		return fmt.Errorf("Init: invalid tunnel IP address %q", ipAddr)
	}
	addr := tcpip.AddrFromSlice(parsedIP.To16())
	addrWithPrefix := addr.WithPrefix()
	addrWithPrefix.PrefixLen = prefixLength

	iface.networkStack = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
	})
	rwcEP, err := RWCEndpointNew(rwc, mtu, 0)
	if err != nil {
		return fmt.Errorf("Init RWCEndpointNew: %w", err)
	}
	iface.endpoint = rwcEP
	var linkEP stack.LinkEndpoint = rwcEP
	if iface.EnableSniffer {
		linkEP = sniffer.New(linkEP)
	}
	nicID := tcpip.NICID(iface.networkStack.UniqueID())
	iface.nicID = nicID
	if err := iface.networkStack.CreateNIC(nicID, linkEP); err != nil {
		return fmt.Errorf("Init CreateNIC: %+v", err)
	}
	protocolAddr := tcpip.ProtocolAddress{
		Protocol:          ipv6.ProtocolNumber,
		AddressWithPrefix: addrWithPrefix,
	}
	if err := iface.networkStack.AddProtocolAddress(nicID, protocolAddr, stack.AddressProperties{}); err != nil {
		return fmt.Errorf("Init AddProtocolAddress: %+v", err)
	}
	iface.networkStack.SetRouteTable([]tcpip.Route{{
		Destination: header.IPv6EmptySubnet,
		NIC:         nicID,
	}})
	return nil
}

func (iface *UserSpaceTUNInterface) TunnelRWCThroughInterface(localPort uint16, remoteAddr net.IP, remotePort uint16, rw io.ReadWriteCloser) error {
	defer rw.Close()
	remote := tcpip.FullAddress{
		NIC:  iface.nicID,
		Addr: tcpip.AddrFromSlice(remoteAddr.To16()),
		Port: remotePort,
	}
	var wq waiter.Queue
	ep, err := iface.networkStack.NewEndpoint(tcp.ProtocolNumber, ipv6.ProtocolNumber, &wq)
	if err != nil {
		return fmt.Errorf("TunnelRWCThroughInterface NewEndpoint: %+v", err)
	}
	ep.SocketOptions().SetKeepAlive(true)
	p := tcpip.KeepaliveIdleOption(30 * time.Second)
	_ = ep.SetSockOpt(&p)
	o := tcpip.KeepaliveIntervalOption(1 * time.Second)
	_ = ep.SetSockOpt(&o)
	if localPort != 0 {
		if err := ep.Bind(tcpip.FullAddress{Port: localPort}); err != nil {
			return fmt.Errorf("TunnelRWCThroughInterface Bind: %+v", err)
		}
	}
	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&waitEntry)
	err = ep.Connect(remote)
	if _, ok := err.(*tcpip.ErrConnectStarted); ok {
		<-notifyCh
		err = ep.LastError()
	}
	wq.EventUnregister(&waitEntry)
	if err != nil {
		return fmt.Errorf("TunnelRWCThroughInterface Connect: %+v", err)
	}
	remoteConn := gonet.NewTCPConn(&wq, ep)
	defer remoteConn.Close()
	return proxyConns(rw, remoteConn)
}

func proxyConns(rw1, rw2 io.ReadWriteCloser) error {
	errCh := make(chan error, 2)
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = rw1.Close()
			_ = rw2.Close()
		})
	}
	copyFn := func(dst, src io.ReadWriteCloser) {
		_, err := io.Copy(dst, src)
		errCh <- err
		closeBoth()
	}
	go copyFn(rw1, rw2)
	go copyFn(rw2, rw1)
	err1 := <-errCh
	err2 := <-errCh
	if err1 != nil && !errors.Is(err1, io.EOF) && !errors.Is(err1, net.ErrClosed) {
		return err1
	}
	if err2 != nil && !errors.Is(err2, io.EOF) && !errors.Is(err2, net.ErrClosed) {
		return err2
	}
	return nil
}

// ConnectUserspaceLockdown starts a userspace TUN over an already-open
// CoreDeviceProxy lockdown connection (iOS 17.4+).
func ConnectUserspaceLockdown(ctx context.Context, connToDevice io.ReadWriteCloser, udid string, ifacePort int) (Tunnel, error) {
	_ = ctx
	tunnelInfo, err := exchangeCoreTunnelParameters(connToDevice)
	if err != nil {
		return Tunnel{}, fmt.Errorf("exchange tunnel parameters: %w", err)
	}
	logf("userspace tunnel negotiated udid=%s mtu=%d", udid, tunnelInfo.ClientParameters.Mtu)

	framedConn := newFramedIPv6Conn(connToDevice)
	iface := UserSpaceTUNInterface{}
	if err = iface.Init(uint32(tunnelInfo.ClientParameters.Mtu), framedConn, tunnelInfo.ClientParameters.Address, 64); err != nil {
		return Tunnel{}, fmt.Errorf("setup userspace interface: %w", err)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", ifacePort)
	if ifacePort <= 0 {
		addr = "127.0.0.1:0"
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return Tunnel{}, fmt.Errorf("listen %s: %w", addr, err)
	}
	actualPort := ifacePort
	if tcpAddr, ok := listener.Addr().(*net.TCPAddr); ok {
		actualPort = tcpAddr.Port
	}
	go listenToConns(iface, listener)

	var closeOnce sync.Once
	var explicitClose atomic.Bool
	doClose := func() error {
		var err error
		closeOnce.Do(func() {
			iface.networkStack.Close()
			err = errors.Join(connToDevice.Close(), listener.Close())
		})
		return err
	}
	go func() {
		iface.endpoint.Wait()
		if explicitClose.Load() {
			return
		}
		logf("userspace tunnel data plane stopped unexpectedly udid=%s", udid)
		_ = doClose()
	}()

	return Tunnel{
		Address:          tunnelInfo.ServerAddress,
		RsdPort:          int(tunnelInfo.ServerRSDPort),
		Udid:             udid,
		UserspaceTUN:     true,
		UserspaceTUNPort: actualPort,
		UserspaceTUNHost: "127.0.0.1",
		closer: func() error {
			explicitClose.Store(true)
			return doClose()
		},
	}, nil
}

func listenToConns(iface UserSpaceTUNInterface, listener net.Listener) {
	for {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		go handleUserspaceConn(iface, client)
	}
}

func handleUserspaceConn(iface UserSpaceTUNInterface, client net.Conn) {
	preamble := make([]byte, 20)
	if _, err := io.ReadFull(client, preamble); err != nil {
		_ = client.Close()
		return
	}
	remoteAddr := net.IP(preamble[:16])
	port := binary.LittleEndian.Uint32(preamble[16:20])
	_ = iface.TunnelRWCThroughInterface(0, remoteAddr, uint16(port), client)
}
