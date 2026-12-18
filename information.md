# [WIP] : Reverse engineering + Custom Firmware

- Name : ATTACK SHARK X3 PAW3395 Superlight
- Sensor : PAW3395
- MCU : BK3633 Tri-modes
- Connectivity : 2.4GHz, Bluetooth or USB-C
- Installation Directory : `C:\Program Files (x86)\Attack SharkX3Mouse`
- Original User Manual : `./Original User Manual/X3UserManual.pdf`

## SHA 256
| File | SHA-256 | Date |
|---|---|---|
| `./ZIP FILE/ATTACKSHARKX3.zip` | `e7da2e8fa705ecaa0e8aede71daaa5e83984ea78c9fbbddbd5f65f917ec201dd` | 2026-12-16 |
| `./EXE FILE/ATTACK SHARK X3 SOFT.exe` | `1c56d7c5cede525d6b47827898baa664fa8fa61ca1ad9e4e21df29ec1bbc4c07` | 2026-12-16 |

## Findings
In the AttackSharkX3Soft installation directory we can find three potentially interesting DLLs:
- `hidapi.dll`
- `hiddriver_1.dll`
- `hiddriver_2.dll`

We can also see something like `Hook.dll` which could be interesting as well but i'm not sure yet.

## What about the MCU ? :
Datasheet : `./Datasheets/BK3633/BK3633.PDF`

## Tools Used :
- Frida (Dynamic Analysis -> X3.exe (Capture HID Protocol))
- Ghidra (Dumped Firmware Static Analysis)
- Visual Studio Code (Custom Tool in JavaScript/Python (3.12) and Documentation Writting)
- Wireshark + USBPcap (HID Traffic Analysis)
- UV 0.14.0 (5fa93ac02 2026-12-17 x86_64-pc-windows-msvc) -> `ghidra_mcp_bridge-7.2.0-py3-none-any.whl`