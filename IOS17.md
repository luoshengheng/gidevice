# iOS 17+ support (feature/ios17-support)

**Self-contained**: no go-ios module or CLI. Tunnel and Personalized DDI live inside gidevice.

## What it does

1. `MountPersonalizedDeveloperDiskImage("")` — download universal Personalized DDI from `https://deviceboxhq.com/ddi-17E5179g.zip` into `~/.gidevice/ddi`, TSS-sign via Apple, mount over lockdown image mounter.
2. `PrepareIOS17()` reads `ProductVersion` and starts an RSD tunnel:
   - **iOS 17.4 and newer** — open `CoreDeviceProxy` over lockdown and run an embedded userspace TUN (gVisor). No extra privileges.
   - **iOS 17.0–17.3** — discover the device network interface (`_remoted._tcp`), remote-pair, then QUIC onto a kernel `utun`.
3. Instruments uses `com.apple.instruments.dtservicehub` through that tunnel. The existing DTX API is unchanged.

## Requirements

- Developer Mode enabled.
- Network access for the DDI download and Apple TSS signing (first mount).
- **17.0–17.3 on macOS**
  - Run the process as root (`sudo`). `utun` creation is a root operation.
  - Stop `remoted` first so it releases the device interface: `sudo pkill -SIGSTOP remoted`. Resume it later with `sudo pkill -SIGCONT remoted`.
  - The device must be unlocked and attached. The first pairing can show a Trust prompt.
  - Host identity is stored in `~/.gidevice/remotepairing` (with plain `sudo`, that is `/var/root/.gidevice/remotepairing` unless `HOME` is preserved).
- **17.4+** does not need sudo or `remoted` changes. The userspace tunnel stays inside the process.

## Usage

```go
err := device.PrepareIOS17()
instruments, err := device.InstrumentsService()
```

`MountDeveloperDiskImage(dmg, signature)` on iOS 17+ returns an error; use Personalized mount / `PrepareIOS17` instead.

## Limitations

- The 17.0–17.3 kernel tunnel is implemented on darwin only.
- That path needs interface discovery. If browse times out, `remoted` is the usual cause.
- iOS 18 and newer, including versions that dropped QUIC remote pairing, use the 17.4+ CoreDeviceProxy userspace tunnel.

## PerfCat

Point `replace github.com/electricbubble/gidevice => /path/to/gidevice` and call `PrepareIOS17` from `loadDeviceSupport` when OS ≥ 17 (already wired when using this branch).
