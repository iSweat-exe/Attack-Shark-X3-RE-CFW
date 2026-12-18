// Captures low-level HID handle opens and transfers through kernel32.dll.

function installKernel32Hooks() {
    attachUnique(findExport('kernel32.dll', 'CreateFileW'), 'kernel32!CreateFileW', {
        onEnter(args) {
            this.path = safeReadUtf16(args[0]);
            this.isHid = isHidPath(this.path);
        },
        onLeave(retval) {
            if (!this.isHid || isInvalidHandle(retval)) return;
            const info = parseDevicePath(this.path);
            const hKey = retval.toString();
            hidHandles.set(hKey, info);
            if (matchesFilter(info)) {
                emitEvent({
                    type: 'device',
                    layer: 'kernel32',
                    func: 'CreateFileW',
                    handle: hKey,
                    device: info.path,
                    vid: hexId(info.vid),
                    pid: hexId(info.pid),
                    mi: info.mi,
                    col: info.col
                });
            }
        }
    });

    attachUnique(findExport('kernel32.dll', 'CreateFileA'), 'kernel32!CreateFileA', {
        onEnter(args) {
            this.path = safeReadAnsi(args[0]);
            this.isHid = isHidPath(this.path);
        },
        onLeave(retval) {
            if (!this.isHid || isInvalidHandle(retval)) return;
            const info = parseDevicePath(this.path);
            const hKey = retval.toString();
            hidHandles.set(hKey, info);
            if (matchesFilter(info)) {
                emitEvent({
                    type: 'device',
                    layer: 'kernel32',
                    func: 'CreateFileA',
                    handle: hKey,
                    device: info.path,
                    vid: hexId(info.vid),
                    pid: hexId(info.pid),
                    mi: info.mi,
                    col: info.col
                });
            }
        }
    });

    attachUnique(findExport('kernel32.dll', 'CloseHandle'), 'kernel32!CloseHandle', {
        onEnter(args) {
            const hKey = args[0].toString();
            if (hidHandles.has(hKey)) {
                const info = hidHandles.get(hKey);
                hidHandles.delete(hKey);
                if (matchesFilter(info)) {
                    emitEvent({
                        type: 'device',
                        layer: 'kernel32',
                        func: 'CloseHandle',
                        handle: hKey,
                        device: info.path,
                        vid: hexId(info.vid),
                        pid: hexId(info.pid)
                    });
                }
            }
        }
    });

    // Ignore other handles to avoid unrelated file traffic.
    attachUnique(findExport('kernel32.dll', 'WriteFile'), 'kernel32!WriteFile', {
        onEnter(args) {
            const hKey = args[0].toString();
            if (!hidHandles.has(hKey)) {
                this.track = false;
                return;
            }
            this.track = true;
            this.hKey = hKey;
            this.info = hidHandles.get(hKey);
            this.len = args[2].toInt32();
            this.writtenPtr = args[3];
            this.bytes = safeReadBytes(args[1], this.len);
        },
        onLeave(retval) {
            if (!this.track) return;
            const ok = retval.toInt32() !== 0;
            const written = safeReadU32(this.writtenPtr);
            emitPacket(
                'kernel32', 'WriteFile', 'OUT',
                this.hKey, this.info, this.bytes, this.len, ok,
                written !== null ? { actualLength: written } : null
            );
        }
    });

    attachUnique(findExport('kernel32.dll', 'ReadFile'), 'kernel32!ReadFile', {
        onEnter(args) {
            const hKey = args[0].toString();
            if (!hidHandles.has(hKey)) {
                this.track = false;
                return;
            }
            this.track = true;
            this.hKey = hKey;
            this.info = hidHandles.get(hKey);
            this.bufPtr = args[1];
            this.len = args[2].toInt32();
            this.readPtr = args[3];
        },
        onLeave(retval) {
            if (!this.track) return;
            const ok = retval.toInt32() !== 0;
            const bytesRead = safeReadU32(this.readPtr);
            const actualLen = (bytesRead !== null && bytesRead > 0) ? bytesRead : (ok ? this.len : 0);
            if (actualLen === 0 && !config.emitEmptyReads) return;
            const bytes = actualLen > 0 ? safeReadBytes(this.bufPtr, actualLen) : null;
            emitPacket(
                'kernel32', 'ReadFile', 'IN',
                this.hKey, this.info, bytes, this.len, ok,
                bytesRead !== null ? { actualLength: bytesRead } : null
            );
        }
    });

    if (config.includeIoctl) {
        attachUnique(findExport('kernel32.dll', 'DeviceIoControl'), 'kernel32!DeviceIoControl', {
            onEnter(args) {
                const hKey = args[0].toString();
                if (!hidHandles.has(hKey)) {
                    this.track = false;
                    return;
                }
                this.track = true;
                this.hKey = hKey;
                this.info = hidHandles.get(hKey);
                this.ioctl = args[1].toInt32() >>> 0;
                this.inLen = args[3].toInt32();
                this.inBytes = this.inLen > 0 ? safeReadBytes(args[2], this.inLen) : null;
                this.outBuf = args[4];
                this.outLen = args[5].toInt32();
                this.retPtr = args[6];
            },
            onLeave(retval) {
                if (!this.track) return;
                const ok = retval.toInt32() !== 0;
                const ioctlName = KNOWN_IOCTLS[this.ioctl] || null;
                const retLen = safeReadU32(this.retPtr);
                const outBytes = (ok && this.outLen > 0 && retLen !== null && retLen > 0)
                    ? safeReadBytes(this.outBuf, retLen)
                    : null;
                const primaryBytes = this.inBytes || outBytes;
                const dir = ioctlName && ioctlName.indexOf('SET_') !== -1 ? 'IOCTL_OUT'
                    : (ioctlName && ioctlName.indexOf('GET_') !== -1 ? 'IOCTL_IN' : 'IOCTL');
                const extra = {
                    ioctl: '0x' + this.ioctl.toString(16).toUpperCase().padStart(8, '0'),
                    ioctlName: ioctlName
                };
                if (this.inBytes && outBytes) {
                    extra.outHex = bufferToHexAndAscii(outBytes).hex;
                }
                emitPacket(
                    'kernel32', 'DeviceIoControl', dir,
                    this.hKey, this.info, primaryBytes,
                    this.inBytes ? this.inLen : this.outLen,
                    ok, extra
                );
            }
        });
    }
}
