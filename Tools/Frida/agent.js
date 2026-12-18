const trackedHandles = new Set();

function toHex(buf) {
    if (!buf) return "";
    const bytes = new Uint8Array(buf);
    const out = new Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) {
        out[i] = bytes[i].toString(16).padStart(2, "0");
    }
    return out.join(" ");
}

function isReadablePtr(ptr) {
    if (!ptr || ptr.isNull()) return false;
    try {
        const range = Process.findRangeByAddress(ptr);
        return range !== null && range.protection.indexOf("r") !== -1;
    } catch (_) {
        return false;
    }
}

function safeReadBytes(ptr, len) {
    if (!isReadablePtr(ptr) || len <= 0 || len > 4096) {
        return null;
    }
    try {
        return ptr.readByteArray(len);
    } catch (_) {
        return null;
    }
}

function findExport(modName, fnName) {
    const mod = Process.findModuleByName(modName);
    if (!mod) return null;
    return mod.findExportByName(fnName);
}

function findKernelExport(fnName) {
    // Prefer KERNELBASE.dll to avoid double-hooking KERNEL32.DLL stubs
    let addr = findExport("KERNELBASE.dll", fnName);
    if (addr) return { module: "KERNELBASE.dll", addr };
    addr = findExport("KERNEL32.DLL", fnName);
    if (addr) return { module: "KERNEL32.DLL", addr };
    return null;
}

function isInterestingDevicePath(path) {
    if (!path) return false;
    const lower = path.toLowerCase();
    return (
        lower.includes("hid#") ||
        lower.includes("usb#") ||
        lower.includes("bthenum#") ||
        lower.includes("bthenum\\") ||
        lower.includes("{4d1e55b2-f16f-11cf-88cb-001111000030}") // HID interface GUID
    );
}

// --- hidapi.dll & HID.DLL ---

function hookWrite(modName, fnName, dir, lenArgIndex) {
    const addr = findExport(modName, fnName);
    if (!addr) return false;

    Interceptor.attach(addr, {
        onEnter(args) {
            const len = args[lenArgIndex].toInt32();
            const data = safeReadBytes(args[1], len);
            if (!data) return;
            send({
                type: "hid",
                dir: dir,
                module: modName,
                fn: fnName,
                handle: args[0].toString(),
                len: len,
                hex: toHex(data)
            });
        }
    });
    return true;
}

function hookRead(modName, fnName, dir, lenArgIndex, isBoolReturn) {
    const addr = findExport(modName, fnName);
    if (!addr) return false;

    Interceptor.attach(addr, {
        onEnter(args) {
            this.handle = args[0].toString();
            this.buf = args[1];
            this.reqLen = args[lenArgIndex].toInt32();
        },
        onLeave(retval) {
            let actualLen = 0;
            if (isBoolReturn) {
                if (retval.toInt32() === 0) return;
                actualLen = this.reqLen;
            } else {
                actualLen = retval.toInt32();
                if (actualLen <= 0) return;
            }
            const data = safeReadBytes(this.buf, actualLen);
            if (!data) return;
            send({
                type: "hid",
                dir: dir,
                module: modName,
                fn: fnName,
                handle: this.handle,
                len: actualLen,
                hex: toHex(data)
            });
        }
    });
    return true;
}

function hookHidOpen(modName, fnName) {
    const addr = findExport(modName, fnName);
    if (!addr) return false;

    Interceptor.attach(addr, {
        onEnter(args) {
            this.vid = args[0].toInt32() & 0xffff;
            this.pid = args[1].toInt32() & 0xffff;
            this.serial = "";
            if (isReadablePtr(args[2])) {
                try {
                    this.serial = args[2].readUtf16String() || "";
                } catch (_) {}
            }
        },
        onLeave(retval) {
            send({
                type: "open",
                module: modName,
                fn: fnName,
                detail: `VID=0x${this.vid.toString(16).padStart(4, "0")} PID=0x${this.pid.toString(16).padStart(4, "0")}${this.serial ? " serial=" + this.serial : ""}`,
                handle: retval.toString()
            });
        }
    });
    return true;
}

function hookHidOpenPath(modName, fnName) {
    const addr = findExport(modName, fnName);
    if (!addr) return false;

    Interceptor.attach(addr, {
        onEnter(args) {
            this.path = "";
            if (isReadablePtr(args[0])) {
                try {
                    this.path = args[0].readCString() || "";
                } catch (_) {}
            }
        },
        onLeave(retval) {
            send({
                type: "open",
                module: modName,
                fn: fnName,
                detail: this.path,
                handle: retval.toString()
            });
        }
    });
    return true;
}

function hookHidEnumerate(modName, fnName) {
    const addr = findExport(modName, fnName);
    if (!addr) return false;

    Interceptor.attach(addr, {
        onEnter(args) {
            const vid = args[0].toInt32() & 0xffff;
            const pid = args[1].toInt32() & 0xffff;
            send({
                type: "open",
                module: modName,
                fn: fnName,
                detail: `Scan VID=0x${vid.toString(16).padStart(4, "0")} PID=0x${pid.toString(16).padStart(4, "0")}`,
                handle: ""
            });
        }
    });
    return true;
}

function hookHidClose(modName, fnName) {
    const addr = findExport(modName, fnName);
    if (!addr) return false;

    Interceptor.attach(addr, {
        onEnter(args) {
            send({
                type: "close",
                module: modName,
                fn: fnName,
                handle: args[0].toString()
            });
        }
    });
    return true;
}

// --- hiddriver_1.dll / hiddriver_2.dll ---

function hookDriverCall(modName, fnName) {
    const addr = findExport(modName, fnName);
    if (!addr) return false;

    Interceptor.attach(addr, {
        onEnter(args) {
            this.args = [args[0], args[1], args[2], args[3]];
            this.argStr = this.args.map(a => a.toString()).join(", ");
            // Safe heuristic preview if signature is (buf, len) or (handle, buf, len)
            this.previewHex = "";
            const tryPairs = [[0, 1], [1, 2]];
            for (const [bIdx, lIdx] of tryPairs) {
                const candidateLen = this.args[lIdx].toInt32();
                if (candidateLen > 0 && candidateLen <= 128 && isReadablePtr(this.args[bIdx])) {
                    const data = safeReadBytes(this.args[bIdx], candidateLen);
                    if (data) {
                        this.previewHex = `[arg${bIdx},len=${candidateLen}] ${toHex(data)}`;
                        break;
                    }
                }
            }
        },
        onLeave(retval) {
            send({
                type: "driver",
                module: modName,
                fn: fnName,
                args: this.argStr,
                retval: retval.toString(),
                hex: this.previewHex
            });
        }
    });
    return true;
}

function hookSetVidPid(modName, fnName) {
    const addr = findExport(modName, fnName);
    if (!addr) return false;

    Interceptor.attach(addr, {
        onEnter(args) {
            const vid = args[0].toInt32() & 0xffff;
            const pid = args[1].toInt32() & 0xffff;
            send({
                type: "open",
                module: modName,
                fn: fnName,
                detail: `VID=0x${vid.toString(16).padStart(4, "0")} PID=0x${pid.toString(16).padStart(4, "0")}`,
                handle: ""
            });
        }
    });
    return true;
}

// --- Low-level Windows file/HID I/O (filtered to HID/USB/BT handles) ---

function hookCreateFile(fnName, isWide) {
    const target = findKernelExport(fnName);
    if (!target) return null;

    Interceptor.attach(target.addr, {
        onEnter(args) {
            this.path = "";
            if (isReadablePtr(args[0])) {
                try {
                    this.path = isWide ? args[0].readUtf16String() : args[0].readCString();
                } catch (_) {}
            }
        },
        onLeave(retval) {
            const handle = retval.toString();
            if (handle !== "0xffffffff" && handle !== "0x0" && isInterestingDevicePath(this.path)) {
                trackedHandles.add(handle);
                send({
                    type: "open",
                    module: target.module,
                    fn: fnName,
                    detail: this.path,
                    handle: handle
                });
            }
        }
    });
    return `${target.module}!${fnName}`;
}

function hookCloseHandle() {
    const target = findKernelExport("CloseHandle");
    if (!target) return null;

    Interceptor.attach(target.addr, {
        onEnter(args) {
            const handle = args[0].toString();
            if (trackedHandles.delete(handle)) {
                send({
                    type: "close",
                    module: target.module,
                    fn: "CloseHandle",
                    handle: handle
                });
            }
        }
    });
    return `${target.module}!CloseHandle`;
}

function hookWriteFile() {
    const target = findKernelExport("WriteFile");
    if (!target) return null;

    Interceptor.attach(target.addr, {
        onEnter(args) {
            const handle = args[0].toString();
            if (!trackedHandles.has(handle)) return;
            const len = args[2].toInt32();
            const data = safeReadBytes(args[1], len);
            if (!data) return;
            send({
                type: "hid",
                dir: "TX_IO",
                module: target.module,
                fn: "WriteFile",
                handle: handle,
                len: len,
                hex: toHex(data)
            });
        }
    });
    return `${target.module}!WriteFile`;
}

function hookReadFile() {
    const target = findKernelExport("ReadFile");
    if (!target) return null;

    Interceptor.attach(target.addr, {
        onEnter(args) {
            const handle = args[0].toString();
            if (!trackedHandles.has(handle)) {
                this.track = false;
                return;
            }
            this.track = true;
            this.handle = handle;
            this.buf = args[1];
            this.reqLen = args[2].toInt32();
            this.bytesReadPtr = args[3];
        },
        onLeave(retval) {
            if (!this.track || retval.toInt32() === 0) return;
            let actualLen = this.reqLen;
            if (isReadablePtr(this.bytesReadPtr)) {
                try {
                    const n = this.bytesReadPtr.readU32();
                    if (n > 0 && n <= 4096) actualLen = n;
                    else if (n === 0) return;
                } catch (_) {}
            }
            const data = safeReadBytes(this.buf, actualLen);
            if (!data) return;
            send({
                type: "hid",
                dir: "RX_IO",
                module: target.module,
                fn: "ReadFile",
                handle: this.handle,
                len: actualLen,
                hex: toHex(data)
            });
        }
    });
    return `${target.module}!ReadFile`;
}

function hookDeviceIoControl() {
    const target = findKernelExport("DeviceIoControl");
    if (!target) return null;

    Interceptor.attach(target.addr, {
        onEnter(args) {
            const handle = args[0].toString();
            if (!trackedHandles.has(handle)) {
                this.track = false;
                return;
            }
            this.track = true;
            this.handle = handle;
            this.ioctl = args[1].toUInt32();
            const inLen = args[3].toInt32();
            const inData = inLen > 0 ? safeReadBytes(args[2], inLen) : null;
            this.inHex = inData ? toHex(inData) : "";
            this.outBuf = args[4];
            this.outLen = args[5].toInt32();
            this.bytesRetPtr = args[6];
        },
        onLeave(retval) {
            if (!this.track) return;
            let outHex = "";
            if (retval.toInt32() !== 0 && this.outLen > 0) {
                let actualOut = this.outLen;
                if (isReadablePtr(this.bytesRetPtr)) {
                    try {
                        const n = this.bytesRetPtr.readU32();
                        if (n >= 0 && n <= 4096) actualOut = n;
                    } catch (_) {}
                }
                if (actualOut > 0) {
                    const outData = safeReadBytes(this.outBuf, actualOut);
                    if (outData) outHex = toHex(outData);
                }
            }
            send({
                type: "ioctl",
                module: target.module,
                fn: "DeviceIoControl",
                handle: this.handle,
                ioctl: "0x" + this.ioctl.toString(16).padStart(8, "0"),
                in_hex: this.inHex,
                out_hex: outHex,
                retval: retval.toInt32()
            });
        }
    });
    return `${target.module}!DeviceIoControl`;
}

// --- BluetoothApis.dll ---

function hookBluetoothCall(fnName) {
    const addr = findExport("BluetoothApis.dll", fnName);
    if (!addr) return null;

    Interceptor.attach(addr, {
        onEnter(args) {
            this.argStr = [args[0], args[1], args[2], args[3]].map(a => a.toString()).join(", ");
        },
        onLeave(retval) {
            send({
                type: "bt",
                module: "BluetoothApis.dll",
                fn: fnName,
                args: this.argStr,
                retval: retval.toString()
            });
        }
    });
    return `BluetoothApis.dll!${fnName}`;
}

rpc.exports = {
    listExports(moduleNames) {
        const result = {};
        for (const name of moduleNames) {
            const mod = Process.findModuleByName(name);
            if (!mod) {
                result[name] = null;
                continue;
            }
            result[name] = mod.enumerateExports().map(exp => ({
                name: exp.name,
                type: exp.type,
                address: exp.address.toString()
            }));
        }
        return result;
    },

    installHooks() {
        const installed = [];
        const add = (label) => {
            if (label) installed.push(label);
        };

        // hidapi.dll (x86 stdcall decorated exports)
        add(hookHidEnumerate("hidapi.dll", "_hid_enumerate@8") && "hidapi.dll!_hid_enumerate@8");
        add(hookHidOpen("hidapi.dll", "_hid_open@12") && "hidapi.dll!_hid_open@12");
        add(hookHidOpenPath("hidapi.dll", "_hid_open_path@4") && "hidapi.dll!_hid_open_path@4");
        add(hookHidClose("hidapi.dll", "_hid_close@4") && "hidapi.dll!_hid_close@4");
        add(hookWrite("hidapi.dll", "_hid_write@12", "TX", 2) && "hidapi.dll!_hid_write@12");
        add(hookWrite("hidapi.dll", "_hid_send_feature_report@12", "TX_FEAT", 2) && "hidapi.dll!_hid_send_feature_report@12");
        add(hookRead("hidapi.dll", "_hid_read@12", "RX", 2, false) && "hidapi.dll!_hid_read@12");
        add(hookRead("hidapi.dll", "_hid_read_timeout@16", "RX", 2, false) && "hidapi.dll!_hid_read_timeout@16");
        add(hookRead("hidapi.dll", "_hid_get_feature_report@12", "RX_FEAT", 2, false) && "hidapi.dll!_hid_get_feature_report@12");
        add(hookRead("hidapi.dll", "_hid_get_input_report@12", "RX", 2, false) && "hidapi.dll!_hid_get_input_report@12");

        // HID.DLL (Windows native API)
        add(hookWrite("HID.DLL", "HidD_SetFeature", "TX_FEAT", 2) && "HID.DLL!HidD_SetFeature");
        add(hookWrite("HID.DLL", "HidD_SetOutputReport", "TX", 2) && "HID.DLL!HidD_SetOutputReport");
        add(hookRead("HID.DLL", "HidD_GetFeature", "RX_FEAT", 2, true) && "HID.DLL!HidD_GetFeature");
        add(hookRead("HID.DLL", "HidD_GetInputReport", "RX", 2, true) && "HID.DLL!HidD_GetInputReport");

        // hiddriver_1.dll & hiddriver_2.dll
        for (const drv of ["hiddriver_1.dll", "hiddriver_2.dll"]) {
            add(hookSetVidPid(drv, "Set_VIDPID") && `${drv}!Set_VIDPID`);
            add(hookDriverCall(drv, "Open_DevMonitor") && `${drv}!Open_DevMonitor`);
            add(hookDriverCall(drv, "Close_DevMonitor") && `${drv}!Close_DevMonitor`);
            add(hookDriverCall(drv, "Open_FeatureDevice") && `${drv}!Open_FeatureDevice`);
            add(hookDriverCall(drv, "Close_FeatureDevice") && `${drv}!Close_FeatureDevice`);
            add(hookDriverCall(drv, "SetFeature") && `${drv}!SetFeature`);
            add(hookDriverCall(drv, "GetFeature") && `${drv}!GetFeature`);
            add(hookDriverCall(drv, "Hid_Read") && `${drv}!Hid_Read`);
            add(hookDriverCall(drv, "Hid_Write") && `${drv}!Hid_Write`);
        }

        // Low-level Windows I/O (filtered to HID / USB / BT device handles)
        add(hookCreateFile("CreateFileW", true));
        add(hookCreateFile("CreateFileA", false));
        add(hookCloseHandle());
        add(hookWriteFile());
        add(hookReadFile());
        add(hookDeviceIoControl());

        // BluetoothApis.dll (discovery & GATT, if exported)
        for (const btFn of [
            "BluetoothFindFirstDevice",
            "BluetoothGetDeviceInfo",
            "BluetoothGATTGetServices",
            "BluetoothGATTGetCharacteristicValue",
            "BluetoothGATTSetCharacteristicValue"
        ]) {
            add(hookBluetoothCall(btFn));
        }

        return installed;
    }
};
