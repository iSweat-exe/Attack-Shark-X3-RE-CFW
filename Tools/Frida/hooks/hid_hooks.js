// Captures HID report and device attribute calls through hid.dll.

function installHidDllHooks() {
    if (!findModuleCI('hid.dll')) return false;

    attachUnique(findExport('hid.dll', 'HidD_SetFeature'), 'hid!HidD_SetFeature', {
        onEnter(args) {
            this.hKey = args[0].toString();
            this.info = getOrCreateHidInfo(args[0]);
            this.len = args[2].toInt32();
            this.bytes = safeReadBytes(args[1], this.len);
        },
        onLeave(retval) {
            emitPacket('hid.dll', 'HidD_SetFeature', 'FEATURE_SET', this.hKey, this.info, this.bytes, this.len, retval.toInt32() !== 0);
        }
    });

    attachUnique(findExport('hid.dll', 'HidD_GetFeature'), 'hid!HidD_GetFeature', {
        onEnter(args) {
            this.hKey = args[0].toString();
            this.info = getOrCreateHidInfo(args[0]);
            this.buf = args[1];
            this.len = args[2].toInt32();
            this.reqReportId = null;
            if (!this.buf.isNull() && this.len > 0) {
                try {
                    this.reqReportId = '0x' + this.buf.readU8().toString(16).toUpperCase().padStart(2, '0');
                } catch (_e) {}
            }
        },
        onLeave(retval) {
            const ok = retval.toInt32() !== 0;
            const bytes = safeReadBytes(this.buf, this.len);
            emitPacket(
                'hid.dll', 'HidD_GetFeature', 'FEATURE_GET',
                this.hKey, this.info, bytes, this.len, ok,
                this.reqReportId ? { requestedReportId: this.reqReportId } : null
            );
        }
    });

    attachUnique(findExport('hid.dll', 'HidD_SetOutputReport'), 'hid!HidD_SetOutputReport', {
        onEnter(args) {
            this.hKey = args[0].toString();
            this.info = getOrCreateHidInfo(args[0]);
            this.len = args[2].toInt32();
            this.bytes = safeReadBytes(args[1], this.len);
        },
        onLeave(retval) {
            emitPacket('hid.dll', 'HidD_SetOutputReport', 'OUT_REPORT', this.hKey, this.info, this.bytes, this.len, retval.toInt32() !== 0);
        }
    });

    attachUnique(findExport('hid.dll', 'HidD_GetInputReport'), 'hid!HidD_GetInputReport', {
        onEnter(args) {
            this.hKey = args[0].toString();
            this.info = getOrCreateHidInfo(args[0]);
            this.buf = args[1];
            this.len = args[2].toInt32();
        },
        onLeave(retval) {
            const bytes = safeReadBytes(this.buf, this.len);
            emitPacket('hid.dll', 'HidD_GetInputReport', 'IN_REPORT', this.hKey, this.info, bytes, this.len, retval.toInt32() !== 0);
        }
    });

    attachUnique(findExport('hid.dll', 'HidD_GetAttributes'), 'hid!HidD_GetAttributes', {
        onEnter(args) {
            this.hKey = args[0].toString();
            this.info = getOrCreateHidInfo(args[0]);
            this.attrsPtr = args[1];
        },
        onLeave(retval) {
            if (retval.toInt32() === 0 || this.attrsPtr.isNull()) return;
            try {
                const vid = this.attrsPtr.add(4).readU16();
                const pid = this.attrsPtr.add(6).readU16();
                const ver = this.attrsPtr.add(8).readU16();
                this.info.vid = vid;
                this.info.pid = pid;
                this.info.version = ver;
                if (matchesFilter(this.info)) {
                    emitEvent({
                        type: 'device',
                        layer: 'hid.dll',
                        func: 'HidD_GetAttributes',
                        handle: this.hKey,
                        device: this.info.path,
                        vid: hexId(vid),
                        pid: hexId(pid),
                        version: hexId(ver)
                    });
                }
            } catch (_e) {}
        }
    });

    ['HidD_GetProductString', 'HidD_GetManufacturerString', 'HidD_GetSerialNumberString'].forEach(fnName => {
        attachUnique(findExport('hid.dll', fnName), `hid!${fnName}`, {
            onEnter(args) {
                this.hKey = args[0].toString();
                this.info = getOrCreateHidInfo(args[0]);
                this.buf = args[1];
            },
            onLeave(retval) {
                if (retval.toInt32() === 0) return;
                const str = safeReadUtf16(this.buf);
                if (matchesFilter(this.info)) {
                    emitEvent({
                        type: 'info',
                        layer: 'hid.dll',
                        func: fnName,
                        handle: this.hKey,
                        vid: hexId(this.info.vid),
                        pid: hexId(this.info.pid),
                        value: str
                    });
                }
            }
        });
    });

    return true;
}
