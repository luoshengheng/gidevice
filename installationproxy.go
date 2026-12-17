package giDevice

import (
	"fmt"
	"github.com/electricbubble/gidevice/pkg/libimobiledevice"
)

var _ InstallationProxy = (*installationProxy)(nil)

func newInstallationProxy(client *libimobiledevice.InstallationProxyClient) *installationProxy {
	return &installationProxy{
		client: client,
	}
}

type installationProxy struct {
	client *libimobiledevice.InstallationProxyClient
}

func (p *installationProxy) Browse(opts ...InstallationProxyOption) (currentList []interface{}, err error) {
	opt := new(installationProxyOption)
	if len(opts) == 0 {
		opt = nil
	} else {
		for _, optFunc := range opts {
			optFunc(opt)
		}
	}

	var pkt libimobiledevice.Packet
	if pkt, err = p.client.NewXmlPacket(
		p.client.NewBasicRequest(libimobiledevice.CommandTypeBrowse, opt),
	); err != nil {
		return nil, err
	}

	if err = p.client.SendPacket(pkt); err != nil {
		return nil, err
	}

	// Browse paginates: each chunk has CurrentIndex/CurrentAmount/CurrentList;
	// the final packet has Status=Complete (often with an empty list). Older code
	// only kept the last packet and dropped User apps that arrived earlier.
	const maxChunks = 1000
	chunks := 0
	for {
		var respPkt libimobiledevice.Packet
		if respPkt, err = p.client.ReceivePacket(); err != nil {
			return nil, err
		}
		var reply libimobiledevice.InstallationProxyBrowseResponse
		if err = respPkt.Unmarshal(&reply); err != nil {
			return nil, err
		}
		if len(reply.CurrentList) > 0 {
			need := reply.CurrentIndex + len(reply.CurrentList)
			if need > len(currentList) {
				grown := make([]interface{}, need)
				copy(grown, currentList)
				currentList = grown
			}
			copy(currentList[reply.CurrentIndex:], reply.CurrentList)
		}
		if reply.Status == "Complete" {
			break
		}
		chunks++
		if chunks >= maxChunks {
			return nil, fmt.Errorf("installation proxy Browse: exceeded %d chunks without Complete", maxChunks)
		}
	}
	// Trim trailing nils if any gap (should not happen on healthy devices).
	for len(currentList) > 0 && currentList[len(currentList)-1] == nil {
		currentList = currentList[:len(currentList)-1]
	}
	return
}

func (p *installationProxy) Lookup(opts ...InstallationProxyOption) (lookupResult interface{}, err error) {
	opt := new(installationProxyOption)
	if len(opts) == 0 {
		opt = nil
	} else {
		for _, optFunc := range opts {
			optFunc(opt)
		}
	}

	var pkt libimobiledevice.Packet
	if pkt, err = p.client.NewXmlPacket(
		p.client.NewBasicRequest(libimobiledevice.CommandTypeLookup, opt),
	); err != nil {
		return nil, err
	}

	if err = p.client.SendPacket(pkt); err != nil {
		return nil, err
	}

	var respPkt libimobiledevice.Packet
	if respPkt, err = p.client.ReceivePacket(); err != nil {
		return nil, err
	}

	var reply libimobiledevice.InstallationProxyLookupResponse
	if err = respPkt.Unmarshal(&reply); err != nil {
		return nil, err
	}
	if reply.Status != "Complete" {
		return nil, fmt.Errorf("installation proxy 'Lookup' status: %s", reply.Status)
	}

	lookupResult = reply.LookupResult

	return

}

func (p *installationProxy) Install(bundleID, packagePath string) (err error) {
	var pkt libimobiledevice.Packet
	if pkt, err = p.client.NewXmlPacket(
		p.client.NewInstallRequest(bundleID, packagePath),
	); err != nil {
		return err
	}

	if err = p.client.SendPacket(pkt); err != nil {
		return err
	}

	var reply libimobiledevice.InstallationProxyInstallResponse
	for len(reply.Error) == 0 {
		var respPkt libimobiledevice.Packet
		if respPkt, err = p.client.ReceivePacket(); err != nil {
			return err
		}
		if err = respPkt.Unmarshal(&reply); err != nil {
			return err
		}
		if reply.Status == "Complete" {
			break
		}
	}

	if len(reply.Error) != 0 {
		return fmt.Errorf("installation proxy 'Install' status: %s (err: %s, desc: %s)", reply.Status, reply.Error, reply.ErrorDescription)
	}

	return
}

func (p *installationProxy) Uninstall(bundleID string) (err error) {
	var pkt libimobiledevice.Packet
	if pkt, err = p.client.NewXmlPacket(
		p.client.NewUninstallRequest(bundleID),
	); err != nil {
		return err
	}

	if err = p.client.SendPacket(pkt); err != nil {
		return err
	}

	var reply libimobiledevice.InstallationProxyInstallResponse
	for len(reply.Error) == 0 {
		var respPkt libimobiledevice.Packet
		if respPkt, err = p.client.ReceivePacket(); err != nil {
			return err
		}
		if err = respPkt.Unmarshal(&reply); err != nil {
			return err
		}
		if reply.Status == "Complete" {
			break
		}
	}

	if len(reply.Error) != 0 {
		return fmt.Errorf("installation proxy 'Uninstall' status: %s (err: %s, desc: %s)", reply.Status, reply.Error, reply.ErrorDescription)
	}
	return
}
