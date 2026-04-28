# 🛡️ AntiVM-Sandbox Detector

## An Advanced Virtual Machine & Sandbox Detection Arsenal

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Platform](https://img.shields.io/badge/platform-Windows-blue)](https://github.com)
[![Research](https://img.shields.io/badge/type-security%20research-red)](https://github.com)

> **Academic-grade virtualized environment detection techniques for security researchers and malware analysts**

---

## 📋 Table of Contents

- [Introduction](#-introduction)
- [Why Detection Matters](#-why-detection-matters)
- [Taxonomy of Detection Techniques](#-taxonomy-of-detection-techniques)
  - [1. Hardware & Resource Fingerprinting](#1-hardware--resource-fingerprinting)
  - [2. Hypervisor Artifacts](#2-hypervisor-artifacts)
  - [3. User Presence Validation](#3-user-presence-validation)
  - [4. Timing & Microarchitectural Attacks](#4-timing--microarchitectural-attacks)
  - [5. Instrumentation & Hooking Detection](#5-instrumentation--hooking-detection)
  - [6. Network & DNS Anomalies](#6-network--dns-anomalies)
  - [7. Behavioral Indicators](#7-behavioral-indicators)
- [Scoring System & False Positive Analysis](#-scoring-system--false-positive-analysis)
- [Implementation Guide](#-implementation-guide)
- [Detection Matrix](#-detection-matrix)
- [Ethical Considerations](#-ethical-considerations)
- [References](#-references)

---

## 🎯 Introduction

Automated malware analysis sandboxes have become the first line of defense in cybersecurity. Consequently, modern malware employs increasingly sophisticated anti-sandbox techniques to detect and evade these controlled environments. This repository provides a comprehensive, research-backed collection of detection methods designed for:

- **Security researchers** understanding evasion tactics
- **Malware analysts** improving sandbox resilience
- **Red teamers** evaluating detection capabilities
- **Blue teamers** building robust analysis environments

Each technique includes detailed analysis of its implementation, effectiveness metrics, and (crucially) **false positive potential**.

---

## 🔍 Why Detection Matters

Sandboxes fundamentally differ from production environments in observable ways:

| Dimension | Production System | Automated Sandbox |
|-----------|------------------|-------------------|
| **Compute resources** | 8-32 cores, 16-64GB RAM | 1-4 cores, 2-8GB RAM |
| **User interaction** | Continuous, chaotic | Minimal, scripted |
| **System age** | Weeks to years | Minutes to hours |
| **Network context** | Real ISP, browsing history | Isolated, sanitized |
| **Thermal management** | Active cooling, sensors | Emulated or absent |
| **Software ecosystem** | Diverse, messy | Minimal, pristine |

These differences create a detectable gap that this tool systematically exploits.

---

## 📚 Taxonomy of Detection Techniques

### 1. Hardware & Resource Fingerprinting

#### 1.1 Memory Capacity Analysis
**Implementation:** `GlobalMemoryStatusEx()`  
**Threshold:** < 2GB → sandbox, 2-3.5GB → suspicious, > 4GB → likely real  

**How it works:** Sandboxes minimize RAM allocation to maximize host density. A modern Windows 10/11 installation cannot function comfortably below 4GB.

**False Positive Analysis:**

| Scenario | Probability | Mitigation |
|----------|-------------|-------------|
| Legacy systems (Windows 7, 2GB) | Medium | Check OS version |
| Embedded/IoT devices | Low | Platform detection |
| Cloud VDI workspaces | Medium | Combine with user behavior |
| Containers (Docker Windows) | Low | Process analysis |

#### 1.2 CPU Core Enumeration
**Implementation:** `GetSystemInfo()` → `dwNumberOfProcessors`  
**Threshold:** ≤ 2 cores → sandbox, 4+ cores → likely real  

**Technical depth:** Most consumer CPUs since 2015 have ≥4 physical cores. Hyper-threading typically presents 8 logical cores. Sandboxes often provision 1-2 vCPUs to maximize host density.

**False Positive Analysis:**
- Low-end netbooks (Atom, Celeron): 2 cores, 10% probability
- Legacy VM for development: Legitimate virtualization, but still a VM
- Cloud micro-instances (t2.nano): Real but cloud-native

**Confidence:** High when combined with hypervisor detection

#### 1.3 Disk Space & Storage Fingerprinting
**Implementation:** `GetDiskFreeSpaceEx()` + `Win32_DiskDrive` WMI  
**Thresholds:**
- Total capacity < 60GB → sandbox
- Free space < 15GB on fresh boot → suspicious
- Disk model contains "VBOX", "VMWARE", "QEMU" → definitive

**Technical note:** Sandboxes frequently use thin-provisioned virtual disks or revert to clean snapshots showing artificially low used space. Real systems accumulate bloat over time.

#### 1.4 Thermal Sensor & Battery Coherence
**Implementation:** `Win32_TemperatureProbe` + `Win32_Battery`  

**Detection logic:**
```text
IF TemperatureProbe returns NULL
   AND Battery claims present (by SMBIOS)
   AND System is classified as "portable"
THEN → Coherence violation → sandbox
```

**Why this works:** Hypervisors rarely emulate motherboard thermal sensors. Laptop users have batteries; desktops don't. Incoherence reveals virtualization.

#### 1.5 Display Resolution & Multi-Monitor
**Implementation:** `EnumDisplaySettings()`, `GetSystemMetrics(SM_CMONITORS)`  
**Suspicious patterns:**
- Resolution 800×600, 1024×768 (4:3 aspect ratio)
- Single monitor (most real users have 1-2 external displays)
- Default color depth (16-bit instead of 32-bit)

**Efficacy:** Declining as sandboxes adopt 1920×1080, but still valuable for low-effort sandboxes.

---

### 2. Hypervisor Artifacts

#### 2.1 MAC Address OUI Fingerprinting
**Implementation:** `GetAdaptersInfo()` → first 3 bytes of MAC  

| Hypervisor | Known OUI Prefixes |
|------------|-------------------|
| VMware | 00:05:69, 00:0C:29, 00:1C:14, 00:50:56 |
| VirtualBox | 08:00:27 |
| Parallels | 00:1C:42 |
| QEMU/KVM | 52:54:00 |
| Xen | 00:16:3E |

**False Positive:** Corporate VDI environments legitimately use VMware/VirtualBox. **Mitigation:** Check for domain membership and enterprise software.

#### 2.2 VMware Backdoor I/O Port
**Implementation:** IN instruction on port `0x5658` with command `0x0A`

```c
__try {
    __asm {
        mov eax, 0x564D5868   // Magic "VMXh"
        mov ebx, 0x0A          // GetVersion command
        mov ecx, 0x0A
        mov dx,  0x5658
        in eax, dx
        cmp ebx, 0x564D5868    // Check response
        je vmware_detected
    }
} __except(EXCEPTION_EXECUTE_HANDLER) { }
```

**Why unfakeable (mostly):** This is hardware-level communication with VMware Tools. Sandboxes must either emulate this port (detectable via timing) or patch the instruction (detectable via hooking detection).

**Confidence:** Near 100% on unmodified VMware

#### 2.3 Registry Artifacts
**Registry paths:**
```
HKLM\HARDWARE\DESCRIPTION\System\SystemBiosVersion ("VBOX", "VMWARE")
HKLM\SOFTWARE\VMware, Inc.\VMware Tools
HKLM\SYSTEM\CurrentControlSet\Services\VBoxGuest
HKLM\HARDWARE\ACPI\DSDT\VBOX__
```

**Reliability:** High, but modern sandboxes may strip these. Works best against commercial automated systems.

#### 2.4 Device & Driver Enumeration
**WMI Query:** `SELECT * FROM Win32_PnPEntity WHERE DeviceID LIKE '%VBOX%'`

**Known device signatures:**
- `PCI\VEN_15AD&DEV_0740` (VMware SVGA II)
- `PCI\VEN_80EE&DEV_BEEF` (VirtualBox Graphics)
- `PCI\VEN_1AF4&DEV_1000` (VirtIO - KVM/QEMU)

#### 2.5 SMBIOS System Information
**Implementation:** `GetSystemFirmwareTable('RSMB')` or WMI `Win32_BIOS`

**Indicator strings:**
- "VirtualBox", "innotek GmbH"
- "VMware", "VMWARE"
- "QEMU", "Bochs", "KVM", "Xen"

**Example legitimate vs. virtual:**

| Field | Real PC | VirtualBox |
|-------|---------|------------|
| Manufacturer | Dell Inc. | innotek GmbH |
| Version | 1.2.3 | VirtualBox |
| Product | XPS 15 | VirtualBox |

---

### 3. User Presence Validation

#### 3.1 Mouse Movement Analysis (Bezier Curves)
**Implementation:** Poll `GetCursorPos()` every 25ms for 5-10 seconds

**Detection logic:**
```python
def is_human_path(points):
    # Calculate angle changes between consecutive segments
    angles = [angle_between(points[i-1], points[i], points[i+1]) 
              for i in range(1, len(points)-1)]
    
    # Human movement has variance in acceleration
    human_variance = np.var(angles) > 0.1
    
    # Scripts produce perfect lines or random noise
    perfect_lines = max(angles) - min(angles) < 0.01
    uniform_noise = np.std(angles) < 0.05
    
    return human_variance and not perfect_lines and not uniform_noise
```

**Why this works:** Human cursor movement has fractal-like properties, micro-pauses, and variable acceleration. Sandbox scripts use linear interpolation or Perlin noise.

**False Positive:** Users dragging windows along straight paths. Mitigation: Sample over longer periods (30+ seconds).

#### 3.2 Last Input Time Analysis
**Implementation:** `GetLastInputInfo()` → milliseconds since last user input

**Detection:**
```text
IF (tick_count - last_input_time > 600000)  // 10 minutes
   AND malware_execution_time < 60000      // Started < 1 min ago
THEN → Suspicious (no user present at execution)
```
**Confidence:** High. Real malware execution typically coincides with user activity (email attachment, download click).

#### 3.3 Browser Artifacts & User Data
**Paths to examine:**
- `%LOCALAPPDATA%\Google\Chrome\User Data\Default\History`
- `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Cookies`
- `%APPDATA%\Mozilla\Firefox\Profiles\*.default\places.sqlite`
- `%USERPROFILE%\Recent\` (shell recently used documents)

**Threshold:** File size < 5KB or zero files → sandbox

**False Positive:** Fresh Windows installation, privacy-focused user. Mitigation: Check system uptime (fresh installs likely have uptime < 2 hours).

#### 3.4 Desktop Personalization
**Registry checks:**
```text
HKCU\Control Panel\Desktop\Wallpaper
HKCU\Control Panel\Desktop\WallpaperStyle
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Wallpapers
```

