package giDevice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/electricbubble/gidevice/pkg/ios17"
	"github.com/electricbubble/gidevice/pkg/ipa"
	"github.com/electricbubble/gidevice/pkg/libimobiledevice"
	"github.com/electricbubble/gidevice/pkg/nskeyedarchiver"
	uuid "github.com/satori/go.uuid"
	"howett.net/plist"
)

const LockdownPort = 62078

var _ Device = (*device)(nil)

func newDevice(client *libimobiledevice.UsbmuxClient, properties DeviceProperties) *device {
	return &device{
		umClient:   client,
		properties: &properties,
		svcMu:      &sync.Mutex{},
	}
}

type device struct {
	umClient       *libimobiledevice.UsbmuxClient
	lockdownClient *libimobiledevice.LockdownClient

	properties *DeviceProperties

	lockdown          *lockdown
	imageMounter      ImageMounter
	screenshot        Screenshot
	simulateLocation  SimulateLocation
	installationProxy InstallationProxy
	instruments       Instruments
	afc               Afc
	houseArrest       HouseArrest
	syslogRelay       SyslogRelay
	diagnosticsRelay  DiagnosticsRelay
	springBoard       SpringBoard
	crashReportMover  CrashReportMover
	pcapd             Pcapd

	// ios17Session is set by PrepareIOS17; enables Instruments over RSD tunnel.
	ios17Session *ios17.Session

	// svcMu 串行化「起服务」全过程：并发新建 usbmux 隧道会被设备侧丢弃（broken pipe）。
	svcMu *sync.Mutex
	// cachedIOSVersion 避免每次 InstrumentsService 都发一次 GetValue。
	cachedIOSVersion []int
	// procIns 进程列表专用常驻会话（AppRunningProcesses 高频调用）。
	procIns Instruments
}

func (d *device) GetLockdown() (lockdown *lockdown, err error) {
	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	return d.lockdown, nil
}

func (d *device) InstrumentsService() (instruments Instruments, err error) {
	return d.instrumentsService()
}

// Close 释放设备持有的连接（lockdown 隧道、iOS 17+ RSD 会话）。
// Device 本身不缓存 Instruments 会话，那些由调用方 Close。
func (d *device) Close() {
	if d.procIns != nil {
		d.procIns.Close()
		d.procIns = nil
	}
	d.InvalidateLockdown()
	if d.ios17Session != nil {
		_ = d.ios17Session.Close()
		d.ios17Session = nil
	}
}

func (d *device) usesIOS17Instruments() bool {
	if d.ios17Session != nil {
		return true
	}
	if len(d.cachedIOSVersion) == 0 {
		ld, err := d.GetLockdown()
		if err != nil {
			return false
		}
		ver, err := ld._getProductVersion()
		if err != nil || len(ver) == 0 {
			return false
		}
		ld.mu.Lock()
		ld.iOSVersion = ver
		ld.mu.Unlock()
		d.cachedIOSVersion = ver
	}
	return DeviceVersion(d.cachedIOSVersion...) >= DeviceVersion(17, 0, 0)
}

// PrepareIOS17 mounts Personalized DDI if needed, starts an RSD tunnel, and stores the session.
// iOS 17.4+ uses the lockdown CoreDeviceProxy userspace tunnel.
// iOS 17.0-17.3 uses remote pairing over the device network interface (root, and remoted stopped on macOS).
func (d *device) PrepareIOS17() error {
	if err := d.ensurePersonalizedDDI(); err != nil {
		return err
	}
	ld, err := d.GetLockdown()
	if err != nil {
		return fmt.Errorf("PrepareIOS17: lockdown: %w", err)
	}
	ver, err := ld._getProductVersion()
	if err != nil {
		return fmt.Errorf("PrepareIOS17: ProductVersion: %w", err)
	}
	productVersion := formatProductVersion(ver)
	if productVersion == "" {
		return fmt.Errorf("PrepareIOS17: empty ProductVersion")
	}
	openService := func(serviceName string) (libimobiledevice.InnerConn, error) {
		ld, err := d.GetLockdown()
		if err != nil {
			return nil, err
		}
		return ld.startServiceConn(serviceName)
	}
	session, err := ios17.Prepare(context.Background(), d.properties.SerialNumber, productVersion, openService)
	if err != nil {
		return err
	}
	if d.ios17Session != nil {
		_ = d.ios17Session.Close()
	}
	d.ios17Session = session
	return nil
}

// ClearIOS17 tears down the embedded tunnel/RSD session.
func (d *device) ClearIOS17() {
	if d.ios17Session != nil {
		_ = d.ios17Session.Close()
		d.ios17Session = nil
	}
	d.instruments = nil
}

func (d *device) instrumentsServiceIOS17() (Instruments, error) {
	if d.ios17Session == nil {
		if err := d.PrepareIOS17(); err != nil {
			return nil, fmt.Errorf("Instruments on iOS 17+ needs tunnel/RSD: %w", err)
		}
	}
	innerConn, err := d.ios17Session.ConnectInstruments()
	if err != nil {
		return nil, err
	}
	client := libimobiledevice.NewInstrumentsClient(innerConn)
	instruments := newInstruments(client)
	if err = instruments.notifyOfPublishedCapabilities(); err != nil {
		instruments.Close()
		return nil, err
	}
	return instruments, nil
}

func (d *device) DiagnosticsRelayService() (diagnostics DiagnosticsRelay, err error) {
	lockdown, err := d.GetLockdown()
	if err == nil {
		return lockdown.DiagnosticsRelayService()
	}
	return nil, err
}

func (d *device) Properties() DeviceProperties {
	return *d.properties
}

func (d *device) NewConnect(port int, timeout ...time.Duration) (InnerConn, error) {
	newClient, err := libimobiledevice.NewUsbmuxClient(timeout...)
	if err != nil {
		return nil, err
	}

	var pkt libimobiledevice.Packet
	if pkt, err = newClient.NewPlistPacket(
		newClient.NewConnectRequest(d.properties.DeviceID, port),
	); err != nil {
		newClient.Close()
		return nil, err
	}

	if err = newClient.SendPacket(pkt); err != nil {
		newClient.Close()
		return nil, err
	}

	if _, err = newClient.ReceivePacket(); err != nil {
		newClient.Close()
		return nil, err
	}

	return newClient.InnerConn(), err
}

func (d *device) ReadPairRecord() (pairRecord *PairRecord, err error) {
	var pkt libimobiledevice.Packet
	if pkt, err = d.umClient.NewPlistPacket(
		d.umClient.NewReadPairRecordRequest(d.properties.SerialNumber),
	); err != nil {
		return nil, err
	}

	if err = d.umClient.SendPacket(pkt); err != nil {
		return nil, err
	}

	var respPkt libimobiledevice.Packet
	if respPkt, err = d.umClient.ReceivePacket(); err != nil {
		return nil, err
	}

	var reply = struct {
		Data []byte `plist:"PairRecordData"`
	}{}
	if err = respPkt.Unmarshal(&reply); err != nil {
		return nil, err
	}

	var record PairRecord
	if _, err = plist.Unmarshal(reply.Data, &record); err != nil {
		return nil, err
	}

	pairRecord = &record
	return
}

func (d *device) SavePairRecord(pairRecord *PairRecord) (err error) {
	var data []byte
	if data, err = plist.Marshal(pairRecord, plist.XMLFormat); err != nil {
		return err
	}

	var pkt libimobiledevice.Packet
	if pkt, err = d.umClient.NewPlistPacket(
		d.umClient.NewSavePairRecordRequest(d.properties.SerialNumber, d.properties.DeviceID, data),
	); err != nil {
		return err
	}

	if err = d.umClient.SendPacket(pkt); err != nil {
		return err
	}

	if _, err = d.umClient.ReceivePacket(); err != nil {
		return err
	}

	return
}

func (d *device) DeletePairRecord() (err error) {
	var pkt libimobiledevice.Packet
	if pkt, err = d.umClient.NewPlistPacket(
		d.umClient.NewDeletePairRecordRequest(d.properties.SerialNumber),
	); err != nil {
		return err
	}

	if err = d.umClient.SendPacket(pkt); err != nil {
		return err
	}

	if _, err = d.umClient.ReceivePacket(); err != nil {
		return err
	}

	return
}

var ldLock sync.Mutex

// lockdownService 复用已建立的 lockdown 连接。
//
// 旧实现每次调用都 NewConnect 一条新的 usbmux 隧道并覆盖 d.lockdownClient，
// 旧连接从不 Close：InstrumentsService / AppRunningProcesses 每秒一次等于每秒漏一条隧道，
// 累积到 usbmuxd/设备上限后所有新服务连接写包直接 broken pipe（表现为「设备还在，但什么都采不到」）。
func (d *device) lockdownService() (lockdown Lockdown, err error) { //modified
	ldLock.Lock()
	defer ldLock.Unlock()
	if d.lockdown != nil && d.lockdownClient != nil {
		return d.lockdown, nil
	}
	d.closeLockdownLocked()
	var innerConn InnerConn
	if innerConn, err = d.NewConnect(LockdownPort, 0); err != nil {
		return nil, err
	}
	d.lockdownClient = libimobiledevice.NewLockdownClient(innerConn)
	d.lockdown = newLockdown(d)
	version, verr := d.lockdown._getProductVersion()
	if verr != nil {
		d.closeLockdownLocked()
		return nil, verr
	}
	d.lockdown.iOSVersion = version
	d.cachedIOSVersion = version
	lockdown = d.lockdown
	return
}

// closeLockdownLocked 关闭并丢弃当前 lockdown 连接，调用方需持有 ldLock。
func (d *device) closeLockdownLocked() {
	if d.lockdownClient != nil {
		d.lockdownClient.Close()
	}
	d.lockdownClient = nil
	d.lockdown = nil
}

// InvalidateLockdown 主动丢弃 lockdown 连接（连接级错误后调用），下次服务调用会重建。
func (d *device) InvalidateLockdown() {
	ldLock.Lock()
	defer ldLock.Unlock()
	d.closeLockdownLocked()
}

// isConnError 判断是否为「连接已坏」级错误，这类错误重连即可恢复，不是设备/权限问题。
func isConnError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, key := range []string{
		"broken pipe",
		"use of closed network connection",
		"connection reset",
		"connection refused",
		"not connected",
		"no route to host",
		"eof",
		"i/o timeout",
		"timed out",
		"bad file descriptor",
	} {
		if strings.Contains(msg, key) {
			return true
		}
	}
	return false
}

func (d *device) QueryType() (LockdownType, error) {
	if _, err := d.lockdownService(); err != nil {
		return LockdownType{}, err
	}
	return d.lockdown.QueryType()
}

func (d *device) GetValue(domain, key string) (v interface{}, err error) {
	// lockdown session 结束后设备会关隧道，复用会 EOF/broken pipe：连接级错误重连再来一次。
	for attempt := 0; attempt < 2; attempt++ {
		v, err = d.getValueOnce(domain, key)
		if err == nil {
			return v, nil
		}
		if attempt == 0 && isConnError(err) {
			d.InvalidateLockdown()
			continue
		}
		return nil, err
	}
	return nil, err
}

func (d *device) getValueOnce(domain, key string) (v interface{}, err error) {
	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	if d.lockdown.pairRecord == nil {
		if err = d.lockdown.handshake(); err != nil {
			return nil, err
		}
	}
	if err = d.lockdown.startSession(d.lockdown.pairRecord); err != nil {
		return nil, err
	}
	if v, err = d.lockdown.GetValue(domain, key); err != nil {
		return nil, err
	}
	err = d.lockdown.stopSession()
	return
}

func (d *device) Pair() (pairRecord *PairRecord, err error) {
	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	return d.lockdown.Pair()
}

func (d *device) imageMounterService() (imageMounter ImageMounter, err error) {
	if d.imageMounter != nil {
		return d.imageMounter, nil
	}
	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	if d.imageMounter, err = d.lockdown.ImageMounterService(); err != nil {
		return nil, err
	}
	imageMounter = d.imageMounter
	return
}

func (d *device) Images(imgType ...string) (imageSignatures [][]byte, err error) {
	if _, err = d.imageMounterService(); err != nil {
		return nil, err
	}
	if len(imgType) == 0 {
		imgType = []string{"Developer"}
	}
	return d.imageMounter.Images(imgType[0])
}

func (d *device) MountDeveloperDiskImage(dmgPath string, signaturePath string) (err error) {
	if d.usesIOS17Instruments() || d.productVersionAtLeast(17, 0, 0) {
		return fmt.Errorf("iOS 17+ requires Personalized Developer Disk Image; use MountPersonalizedDeveloperDiskImage / PrepareIOS17 (classic .dmg+.signature mount is unsupported)")
	}
	if _, err = d.imageMounterService(); err != nil {
		return err
	}
	devImgPath := "/private/var/mobile/Media/PublicStaging/staging.dimage"
	return d.imageMounter.UploadImageAndMount("Developer", devImgPath, dmgPath, signaturePath)
}

func formatProductVersion(parts []int) string {
	if len(parts) == 0 {
		return ""
	}
	s := make([]string, len(parts))
	for i, n := range parts {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ".")
}

func (d *device) productVersionAtLeast(maj, min, patch int) bool {
	ld, err := d.GetLockdown()
	if err != nil {
		return false
	}
	ver, err := ld._getProductVersion()
	if err != nil || len(ver) == 0 {
		return false
	}
	return DeviceVersion(ver...) >= DeviceVersion(maj, min, patch)
}

// ensurePersonalizedDDI downloads and mounts Personalized DDI when needed.
func (d *device) ensurePersonalizedDDI() error {
	err := d.MountPersonalizedDeveloperDiskImage("")
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "already") || strings.Contains(msg, "AlreadyMounted") || strings.Contains(msg, "ImagePresent") {
		return nil
	}
	if strings.Contains(msg, "DeviceLocked") || strings.Contains(msg, "PasswordProtected") ||
		strings.Contains(msg, "Developer mode is not enabled") || strings.Contains(msg, "ImageMountFailed") {
		_ = d.RevealDeveloperMode()
		return fmt.Errorf("personalized DDI mount failed: unlock the device and enable Developer Mode (设置 → 隐私与安全性 → 开发者模式), then reboot if prompted: %w", err)
	}
	// Continue: DDI may already be mounted; CoreDeviceProxy will fail clearly if not.
	debugLog("personalized DDI mount: " + msg)
	return nil
}

// MountPersonalizedDeveloperDiskImage mounts an iOS 17+ Personalized DDI.
// If restoreDir is empty, downloads the universal image under ~/.gidevice/ddi.
func (d *device) MountPersonalizedDeveloperDiskImage(restoreDir string) error {
	return ios17.MountPersonalized(restoreDir, func(service string) (libimobiledevice.InnerConn, error) {
		ld, err := d.GetLockdown()
		if err != nil {
			return nil, err
		}
		return ld.startServiceConn(service)
	}, func(domain, key string) (interface{}, error) {
		return d.GetValue(domain, key)
	})
}

// RevealDeveloperMode exposes the Developer Mode toggle in Settings (AMFI action 0).
func (d *device) RevealDeveloperMode() error {
	return ios17.RevealDeveloperMode(func(service string) (libimobiledevice.InnerConn, error) {
		ld, err := d.GetLockdown()
		if err != nil {
			return nil, err
		}
		return ld.startServiceConn(service)
	})
}

func (d *device) screenshotService() (screenshot Screenshot, err error) {
	if d.screenshot != nil {
		return d.screenshot, nil
	}

	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	if d.screenshot, err = d.lockdown.ScreenshotService(); err != nil {
		return nil, err
	}
	screenshot = d.screenshot
	return
}

func (d *device) Screenshot() (raw *bytes.Buffer, err error) {
	if _, err = d.screenshotService(); err != nil {
		return nil, err
	}
	return d.screenshot.Take()
}

func (d *device) simulateLocationService() (simulateLocation SimulateLocation, err error) {
	if d.simulateLocation != nil {
		return d.simulateLocation, nil
	}
	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	if d.simulateLocation, err = d.lockdown.SimulateLocationService(); err != nil {
		return nil, err
	}
	simulateLocation = d.simulateLocation
	return
}

func (d *device) SimulateLocationUpdate(longitude float64, latitude float64, coordinateSystem ...CoordinateSystem) (err error) {
	if _, err = d.simulateLocationService(); err != nil {
		return err
	}
	return d.simulateLocation.Update(longitude, latitude, coordinateSystem...)
}

func (d *device) SimulateLocationRecover() (err error) {
	if _, err = d.simulateLocationService(); err != nil {
		return err
	}
	return d.simulateLocation.Recover()
}

func (d *device) installationProxyService() (installationProxy InstallationProxy, err error) {
	if d.installationProxy != nil {
		return d.installationProxy, nil
	}
	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	if d.installationProxy, err = d.lockdown.InstallationProxyService(); err != nil {
		return nil, err
	}
	installationProxy = d.installationProxy
	return
}

func (d *device) InstallationProxyBrowse(opts ...InstallationProxyOption) (currentList []interface{}, err error) {
	if _, err = d.installationProxyService(); err != nil {
		return nil, err
	}
	return d.installationProxy.Browse(opts...)
}

var lplLock sync.Mutex

func (d *device) InstallationProxyLookup(opts ...InstallationProxyOption) (lookupResult interface{}, err error) { //modified
	lplLock.Lock()
	defer lplLock.Unlock()
	if _, err = d.installationProxyService(); err != nil {
		return nil, err
	}
	return d.installationProxy.Lookup(opts...)
}

func (d *device) instrumentsService() (instruments Instruments, err error) {
	// Do not cache Instruments clients. Callers (e.g. loadDeviceSupport) may Close() a
	// probe connection; returning that dead cached client breaks AppRunningProcesses /
	// sysmontap with "use of closed network connection" on both pre-17 and iOS 17+.
	if d.usesIOS17Instruments() {
		return d.instrumentsServiceIOS17()
	}
	// 连接级失败（设备重插、usbmuxd 回收隧道）丢一次连接重建即可恢复，
	// 不把 broken pipe 直接抛给业务层。
	for attempt := 0; attempt < 2; attempt++ {
		if _, err = d.lockdownService(); err != nil {
			if attempt == 0 && isConnError(err) {
				d.InvalidateLockdown()
				continue
			}
			return nil, err
		}
		instruments, err = d.lockdown.InstrumentsService()
		if err == nil {
			return instruments, nil
		}
		if attempt == 0 && isConnError(err) {
			d.InvalidateLockdown()
			continue
		}
		return nil, err
	}
	return nil, err
}

func (d *device) AppLaunch(bundleID string, opts ...AppLaunchOption) (pid int, err error) {
	instruments, err := d.instrumentsService()
	if err != nil {
		return 0, err
	}
	return instruments.AppLaunch(bundleID, opts...)
}

func (d *device) AppKill(pid int) (err error) {
	instruments, err := d.instrumentsService()
	if err != nil {
		return err
	}
	return instruments.AppKill(pid)
}

var appRunningProcessesMu sync.Mutex

// AppRunningProcesses 复用一条常驻 Instruments 会话。
//
// 旧实现每次调用都新建 Instruments 并 Close：轮询进程存活时每秒一条，
// 设备侧来不及回收，几分钟就把 usbmux 隧道/会话用满，之后所有请求（含流量、GPU）
// 一律 broken pipe。这里改成「失败才重开」，把 churn 降到 0。
func (d *device) AppRunningProcesses() (processes []Process, err error) {
	// iOS 17+ RSD 隧道上并发 ConnectInstruments + runningProcesses 会互相拖死到 30s 超时。
	appRunningProcessesMu.Lock()
	defer appRunningProcessesMu.Unlock()

	if d.procIns != nil {
		if processes, err = d.procIns.AppRunningProcesses(); err == nil {
			return processes, nil
		}
		d.procIns.Close()
		d.procIns = nil
	}

	instruments, err := d.instrumentsService()
	if err != nil {
		return nil, err
	}
	processes, err = instruments.AppRunningProcesses()
	if err != nil {
		instruments.Close()
		return nil, err
	}
	d.procIns = instruments
	return processes, nil
}

func (d *device) AppList(opts ...AppListOption) (apps []Application, err error) {
	instruments, err := d.instrumentsService()
	if err != nil {
		return nil, err
	}
	return instruments.AppList(opts...)
}

func (d *device) DeviceInfo() (devInfo *DeviceInfo, err error) {
	instruments, err := d.instrumentsService()
	if err != nil {
		return nil, err
	}
	return instruments.DeviceInfo()
}

func (d *device) testmanagerdService() (testmanagerd Testmanagerd, err error) {
	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	if testmanagerd, err = d.lockdown.TestmanagerdService(); err != nil {
		return nil, err
	}
	return
}

func (d *device) AfcService() (afc Afc, err error) {
	if d.afc != nil {
		return d.afc, nil
	}
	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	if d.afc, err = d.lockdown.AfcService(); err != nil {
		return nil, err
	}
	afc = d.afc
	return
}

func (d *device) AppInstall(ipaPath string) (err error) {
	if _, err = d.AfcService(); err != nil {
		return err
	}

	stagingPath := "PublicStaging"
	if _, err = d.afc.Stat(stagingPath); err != nil {
		if err != ErrAfcStatNotExist {
			return err
		}
		if err = d.afc.Mkdir(stagingPath); err != nil {
			return fmt.Errorf("app install: %w", err)
		}
	}

	var info map[string]interface{}
	if info, err = ipa.Info(ipaPath); err != nil {
		return err
	}
	bundleID, ok := info["CFBundleIdentifier"]
	if !ok {
		return errors.New("can't find 'CFBundleIdentifier'")
	}

	installationPath := path.Join(stagingPath, fmt.Sprintf("%s.ipa", bundleID))

	var data []byte
	if data, err = os.ReadFile(ipaPath); err != nil {
		return err
	}
	if err = d.afc.WriteFile(installationPath, data, AfcFileModeWr); err != nil {
		return err
	}

	if _, err = d.installationProxyService(); err != nil {
		return err
	}

	return d.installationProxy.Install(fmt.Sprintf("%s", bundleID), installationPath)
}

func (d *device) AppUninstall(bundleID string) (err error) {
	if _, err = d.installationProxyService(); err != nil {
		return err
	}

	return d.installationProxy.Uninstall(bundleID)
}

func (d *device) HouseArrestService() (houseArrest HouseArrest, err error) {
	if d.houseArrest != nil {
		return d.houseArrest, nil
	}
	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	if d.houseArrest, err = d.lockdown.HouseArrestService(); err != nil {
		return nil, err
	}
	houseArrest = d.houseArrest
	return
}

func (d *device) syslogRelayService() (syslogRelay SyslogRelay, err error) {
	if d.syslogRelay != nil {
		return d.syslogRelay, nil
	}
	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	if d.syslogRelay, err = d.lockdown.SyslogRelayService(); err != nil {
		return nil, err
	}
	syslogRelay = d.syslogRelay
	return
}

func (d *device) Syslog() (lines <-chan string, err error) {
	if _, err = d.syslogRelayService(); err != nil {
		return nil, err
	}
	return d.syslogRelay.Lines(), nil
}

func (d *device) SyslogStop() {
	if d.syslogRelay == nil {
		return
	}
	d.syslogRelay.Stop()
}

func (d *device) Reboot() (err error) {
	if _, err = d.lockdownService(); err != nil {
		return
	}
	if d.diagnosticsRelay, err = d.lockdown.DiagnosticsRelayService(); err != nil {
		return
	}
	if err = d.diagnosticsRelay.Reboot(); err != nil {
		return
	}
	return
}

func (d *device) Shutdown() (err error) {
	if _, err = d.lockdownService(); err != nil {
		return
	}
	if d.diagnosticsRelay, err = d.lockdown.DiagnosticsRelayService(); err != nil {
		return
	}
	if err = d.diagnosticsRelay.Shutdown(); err != nil {
		return
	}
	return
}

func (d *device) springBoardService() (springBoard SpringBoard, err error) {
	if d.springBoard != nil {
		return d.springBoard, nil
	}
	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	if d.springBoard, err = d.lockdown.SpringBoardService(); err != nil {
		return nil, err
	}
	springBoard = d.springBoard
	return
}

func (d *device) GetIconPNGData(bundleId string) (raw *bytes.Buffer, err error) {
	if _, err = d.lockdownService(); err != nil {
		return
	}
	if d.springBoard, err = d.lockdown.SpringBoardService(); err != nil {
		return
	}
	if raw, err = d.springBoard.GetIconPNGData(bundleId); err != nil {
		return
	}
	return
}

func (d *device) GetInterfaceOrientation() (orientation libimobiledevice.OrientationState, err error) {
	if _, err = d.springBoardService(); err != nil {
		return
	}
	if orientation, err = d.springBoard.GetInterfaceOrientation(); err != nil {
		return
	}
	return
}

func (d *device) PcapdService() (pcapd Pcapd, err error) {
	// if d.pcapd != nil {
	// 	return d.pcapd, nil
	// }
	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	if d.pcapd, err = d.lockdown.PcapdService(); err != nil {
		return nil, err
	}
	pcapd = d.pcapd
	return
}

func (d *device) Pcap() (lines <-chan []byte, err error) {
	if _, err = d.PcapdService(); err != nil {
		return nil, err
	}
	return d.pcapd.Packet(), nil
}

func (d *device) PcapStop() {
	if d.pcapd == nil {
		return
	}
	d.pcapd.Stop()
}

func (d *device) crashReportMoverService() (crashReportMover CrashReportMover, err error) {
	if d.crashReportMover != nil {
		return d.crashReportMover, nil
	}
	if _, err = d.lockdownService(); err != nil {
		return nil, err
	}
	if d.crashReportMover, err = d.lockdown.CrashReportMoverService(); err != nil {
		return nil, err
	}
	crashReportMover = d.crashReportMover
	return
}

func (d *device) MoveCrashReport(hostDir string, opts ...CrashReportMoverOption) (err error) {
	if _, err = d.crashReportMoverService(); err != nil {
		return err
	}
	return d.crashReportMover.Move(hostDir, opts...)
}

func (d *device) XCTest(bundleID string, opts ...XCTestOption) (out <-chan string, cancel context.CancelFunc, err error) {
	xcTestOpt := defaultXCTestOption()
	for _, fn := range opts {
		fn(xcTestOpt)
	}

	ctx, cancelFunc := context.WithCancel(context.TODO())
	_out := make(chan string)

	xcodeVersion := uint64(30)

	var tmSrv1 Testmanagerd
	if tmSrv1, err = d.testmanagerdService(); err != nil {
		return _out, cancelFunc, err
	}

	var xcTestManager1 XCTestManagerDaemon
	if xcTestManager1, err = tmSrv1.newXCTestManagerDaemon(); err != nil {
		return _out, cancelFunc, err
	}

	var version []int
	if version, err = d.lockdown._getProductVersion(); err != nil {
		return _out, cancelFunc, err
	}

	if DeviceVersion(version...) >= DeviceVersion(11, 0, 0) {
		if err = xcTestManager1.initiateControlSession(xcodeVersion); err != nil {
			return _out, cancelFunc, err
		}
	}

	var tmSrv2 Testmanagerd
	if tmSrv2, err = d.testmanagerdService(); err != nil {
		return _out, cancelFunc, err
	}

	var xcTestManager2 XCTestManagerDaemon
	if xcTestManager2, err = tmSrv2.newXCTestManagerDaemon(); err != nil {
		return _out, cancelFunc, err
	}

	xcTestManager2.registerCallback("_XCT_logDebugMessage:", func(m libimobiledevice.DTXMessageResult) {
		// more information ( each operation )
		// fmt.Println("###### xcTestManager2 ### -->", m)
		if strings.Contains(fmt.Sprintf("%s", m), "Received test runner ready reply with error: (null)") {
			// fmt.Println("###### xcTestManager2 ### -->", fmt.Sprintf("%v", m.Aux[0]))
			time.Sleep(time.Second)
			if err = xcTestManager2.startExecutingTestPlan(xcodeVersion); err != nil {
				debugLog(fmt.Sprintf("startExecutingTestPlan %d: %s", xcodeVersion, err))
				return
			}
		}
	})
	xcTestManager2.registerCallback("_Golang-iDevice_Unregistered", func(m libimobiledevice.DTXMessageResult) {
		// more information
		//  _XCT_testRunnerReadyWithCapabilities:
		//  _XCT_didBeginExecutingTestPlan
		//  _XCT_didBeginInitializingForUITesting
		//  _XCT_testSuite:didStartAt:
		//  _XCT_testCase:method:willStartActivity:
		//  _XCT_testCase:method:didFinishActivity:
		//  _XCT_testCaseDidStartForTestClass:method:
		// fmt.Println("###### xcTestManager2 ### _Unregistered -->", m)
	})

	sessionId := uuid.NewV4()
	if err = xcTestManager2.initiateSession(xcodeVersion, nskeyedarchiver.NewNSUUID(sessionId.Bytes())); err != nil {
		return _out, cancelFunc, err
	}

	if _, err = d.installationProxyService(); err != nil {
		return _out, cancelFunc, err
	}

	var vResult interface{}
	if vResult, err = d.installationProxy.Lookup(WithBundleIDs(bundleID)); err != nil {
		return _out, cancelFunc, err
	}

	lookupResult := vResult.(map[string]interface{})
	lookupResult = lookupResult[bundleID].(map[string]interface{})
	appContainer := lookupResult["Container"].(string)
	appPath := lookupResult["Path"].(string)

	var pathXCTestCfg string
	if pathXCTestCfg, err = d._uploadXCTestConfiguration(bundleID, sessionId, lookupResult); err != nil {
		return _out, cancelFunc, err
	}

	if d.instruments, err = d.instrumentsService(); err != nil {
		return _out, cancelFunc, err
	}

	if err = d.instruments.appProcess(bundleID); err != nil {
		return _out, cancelFunc, err
	}

	pathXCTestConfiguration := appContainer + pathXCTestCfg

	appEnv := map[string]interface {
	}{
		"CA_ASSERT_MAIN_THREAD_TRANSACTIONS": "0",
		"CA_DEBUG_TRANSACTIONS":              "0",
		"DYLD_FRAMEWORK_PATH":                appPath + "/Frameworks:",
		"DYLD_LIBRARY_PATH":                  appPath + "/Frameworks",
		"NSUnbufferedIO":                     "YES",
		"SQLITE_ENABLE_THREAD_ASSERTIONS":    "1",
		"WDA_PRODUCT_BUNDLE_IDENTIFIER":      "",
		"XCTestConfigurationFilePath":        pathXCTestConfiguration, // Running tests with active test configuration:
		// "XCTestBundlePath":        fmt.Sprintf("%s/PlugIns/%s.xctest", appPath, name), // !!! ERROR
		// "XCTestSessionIdentifier": sessionId.String(), // !!! ERROR
		// "XCTestSessionIdentifier":  "",
		"XCODE_DBG_XPC_EXCLUSIONS": "com.apple.dt.xctestSymbolicator",
		"MJPEG_SERVER_PORT":        "",
		"USE_PORT":                 "",
		"LLVM_PROFILE_FILE":        appContainer + "/tmp/%p.profraw",
	}
	if DeviceVersion(version...) >= DeviceVersion(11, 0, 0) {
		appEnv["DYLD_INSERT_LIBRARIES"] = "/Developer/usr/lib/libMainThreadChecker.dylib"
		appEnv["OS_ACTIVITY_DT_MODE"] = "YES"
	}
	appArgs := []interface{}{
		"-NSTreatUnknownArgumentsAsOpen", "NO",
		"-ApplePersistenceIgnoreState", "YES",
	}
	appOpt := map[string]interface{}{
		"StartSuspendedKey": uint64(0),
	}
	if DeviceVersion(version...) >= DeviceVersion(12, 0, 0) {
		appOpt["ActivateSuspended"] = uint64(1)
	}

	if len(xcTestOpt.appEnv) != 0 {
		for k, v := range xcTestOpt.appEnv {
			appEnv[k] = v
		}
	}

	if len(xcTestOpt.appOpt) != 0 {
		for k, v := range xcTestOpt.appEnv {
			appOpt[k] = v
		}
	}

	d.instruments.RegisterCallback("outputReceived:fromProcess:atTime:", func(m libimobiledevice.DTXMessageResult) {
		// fmt.Println("###### instruments ### -->", m.Aux[0])
		_out <- fmt.Sprintf("%s", m.Aux[0])
	})

	var pid int
	if pid, err = d.instruments.AppLaunch(bundleID,
		WithAppPath(appPath),
		WithEnvironment(appEnv),
		WithArguments(appArgs),
		WithOptions(appOpt),
		WithKillExisting(true),
	); err != nil {
		return _out, cancelFunc, err
	}

	// see https://github.com/electricbubble/gidevice/issues/31
	// if err = d.instruments.startObserving(pid); err != nil {
	// 	return _out, cancelFunc, err
	// }

	if DeviceVersion(version...) >= DeviceVersion(12, 0, 0) {
		err = xcTestManager1.authorizeTestSession(pid)
	} else if DeviceVersion(version...) <= DeviceVersion(9, 0, 0) {
		err = xcTestManager1.initiateControlSessionForTestProcessID(pid)
	} else {
		err = xcTestManager1.initiateControlSessionForTestProcessIDProtocolVersion(pid, xcodeVersion)
	}
	if err != nil {
		return _out, cancelFunc, err
	}

	go func() {
		d.instruments.RegisterCallback("_Golang-iDevice_Over", func(_ libimobiledevice.DTXMessageResult) {
			cancelFunc()
		})

		<-ctx.Done()
		tmSrv1.close()
		tmSrv2.close()
		xcTestManager1.close()
		xcTestManager2.close()
		if _err := d.AppKill(pid); _err != nil {
			debugLog(fmt.Sprintf("xctest kill: %d", pid))
		}
		// time.Sleep(time.Second)
		close(_out)
		return
	}()

	return _out, cancelFunc, err
}

func (d *device) _uploadXCTestConfiguration(bundleID string, sessionId uuid.UUID, lookupResult map[string]interface{}) (pathXCTestCfg string, err error) {
	if _, err = d.HouseArrestService(); err != nil {
		return "", err
	}

	var appAfc Afc
	if appAfc, err = d.houseArrest.Container(bundleID); err != nil {
		return "", err
	}

	appTmpFilenames, err := appAfc.ReadDir("/tmp")
	if err != nil {
		return "", err
	}

	for _, tName := range appTmpFilenames {
		if strings.HasSuffix(tName, ".xctestconfiguration") {
			if _err := appAfc.Remove(fmt.Sprintf("/tmp/%s", tName)); _err != nil {
				debugLog(fmt.Sprintf("remove /tmp/%s: %s", tName, err))
				continue
			}
		}
	}

	nameExec := lookupResult["CFBundleExecutable"].(string)
	name := nameExec[:len(nameExec)-len("-Runner")]
	appPath := lookupResult["Path"].(string)

	pathXCTestCfg = fmt.Sprintf("/tmp/%s-%s.xctestconfiguration", name, strings.ToUpper(sessionId.String()))

	var content []byte
	if content, err = nskeyedarchiver.Marshal(
		nskeyedarchiver.NewXCTestConfiguration(
			nskeyedarchiver.NewNSUUID(sessionId.Bytes()),
			nskeyedarchiver.NewNSURL(fmt.Sprintf("%s/PlugIns/%s.xctest", appPath, name)),
			bundleID,
			appPath,
		),
	); err != nil {
		return "", err
	}

	if err = appAfc.WriteFile(pathXCTestCfg, content, AfcFileModeWr); err != nil {
		return "", err
	}

	return
}
