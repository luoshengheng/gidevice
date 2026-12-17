package giDevice

import (
	"bytes"
	"fmt"

	"github.com/electricbubble/gidevice/pkg/libimobiledevice"
	"howett.net/plist"
)

func newDiagnosticsRelay(client *libimobiledevice.DiagnosticsRelayClient) *diagnostics {
	return &diagnostics{
		client: client,
	}
}

type diagnostics struct {
	client *libimobiledevice.DiagnosticsRelayClient
}

func (d *diagnostics) Reboot() (err error) {
	var pkt libimobiledevice.Packet
	if pkt, err = d.client.NewXmlPacket(
		d.client.NewBasicRequest("Restart"),
	); err != nil {
		return
	}
	if err = d.client.SendPacket(pkt); err != nil {
		return err
	}
	return
}

func (d *diagnostics) Shutdown() (err error) {
	var pkt libimobiledevice.Packet
	if pkt, err = d.client.NewXmlPacket(
		d.client.NewBasicRequest("Shutdown"),
	); err != nil {
		return
	}
	if err = d.client.SendPacket(pkt); err != nil {
		return err
	}
	return
}

// IORegistryByClass queries diagnostics_relay IORegistry for the given EntryClass
// (e.g. IOPMPowerSource, AppleSmartBatteryPack) and returns the Diagnostics payload.
func (d *diagnostics) IORegistryByClass(entryClass string) (result interface{}, err error) {
	if entryClass == "" {
		return nil, fmt.Errorf("entryClass is empty")
	}
	var pkt libimobiledevice.Packet
	if pkt, err = d.client.NewXmlPacket(
		map[string]string{"Request": "IORegistry", "EntryClass": entryClass},
	); err != nil {
		return
	}
	if err = d.client.SendPacket(pkt); err != nil {
		return
	}
	var response []byte
	if response, err = d.client.ReceiveBytes(); err != nil {
		return
	}
	buf := bytes.NewReader(response)
	decoder := plist.NewDecoder(buf)
	err = decoder.Decode(&result)
	return
}

// DumpBattery returns IOPMPowerSource IORegistry data.
// On newer iOS, Temperature is no longer on that entry; fill it from
// AppleSmartBatteryPack.BatteryData.Temperature (hundredths of °C), matching pymobiledevice3.
func (d *diagnostics) DumpBattery() (result interface{}, err error) {
	result, err = d.IORegistryByClass("IOPMPowerSource")
	if err != nil {
		return
	}
	io := extractIORegistry(result)
	if io == nil {
		return
	}
	if _, hasTemp := io["Temperature"]; hasTemp && io["Temperature"] != nil {
		return
	}
	packResult, packErr := d.IORegistryByClass("AppleSmartBatteryPack")
	if packErr != nil {
		return result, nil // keep power-source data even if pack query fails
	}
	packIO := extractIORegistry(packResult)
	if packIO == nil {
		return
	}
	batteryData, _ := packIO["BatteryData"].(map[string]interface{})
	if batteryData == nil {
		return
	}
	if temp, ok := batteryData["Temperature"]; ok && temp != nil {
		io["Temperature"] = temp
	}
	return
}

func extractIORegistry(result interface{}) map[string]interface{} {
	root, ok := result.(map[string]interface{})
	if !ok {
		return nil
	}
	diag, ok := root["Diagnostics"].(map[string]interface{})
	if !ok {
		return nil
	}
	io, _ := diag["IORegistry"].(map[string]interface{})
	return io
}

func (d *diagnostics) Close() {
	connc := d.client.InnerConn()
	if connc != nil {
		connc.Close()
	}
}
