# AI-IPS Windows Endpoint Bundle

This bundle is for 64-bit Windows computers. It runs the passive rule detector;
it does not include the experimental ML model, enable blocking, or install an
auto-start service.

## Prerequisites

- 64-bit Python 3.12 and the `py.exe` launcher
- Npcap installed separately for live capture, in WinPcap API-compatible mode
- An elevated terminal for live packet capture
- Access to PyPI or an approved package mirror during installation

Npcap and Python are not bundled. Offline PCAP replay does not require Npcap.
The package script writes a SHA-256 checksum beside the ZIP. A checksum can
detect accidental corruption but does not authenticate the publisher.

## Install and run

1. Extract the ZIP to a writable folder.
2. Run `.\install_windows.ps1` to create `.venv` and install the pinned Scapy
   dependency.
3. In an elevated terminal, list interfaces:

   ```powershell
   .\run_ai_ips_rules_only.bat --list-interfaces
   ```

4. Start passive monitoring with the desired interface index:

   ```powershell
   .\run_ai_ips_rules_only.bat --interface 0
   ```

The launcher sets logs to `%LOCALAPPDATA%\AI-IPS\logs`. It does not configure
startup persistence or packet blocking. Use your organization's approved
software deployment process to distribute and update the bundle.

## Offline PCAP replay

After installation, replay a capture without opening an interface or sending
traffic:

```powershell
.\.venv\Scripts\python.exe -m backend.main --pcap .\capture.pcap
```

Alerts are written to the security log; packet-by-packet metadata is not
logged. Treat detector thresholds as initial lab values and validate against
independent, labeled traffic before relying on alerts operationally.
