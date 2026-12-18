// Captures calls to hidapi.dll and vendor driver DLLs even when loaded late.

const OEM_EXPORT_RE = /(open_feature|close_feature|getfeature|setfeature|hid_read|hid_write|set_vidpid|get_vidpid|open_?device|close_?device|send.*report|get.*report|set.*dpi|get.*dpi|battery|macro|poll)/i;

function installHidapiHooks(modName) {
    const mod = findModuleCI(modName);
    if (!mod) return false;

    attachUnique(mod.findExportByName('hid_enumerate'), `${mod.name}!hid_enumerate`, {
        onEnter(args) {
            const vid = args[0].toInt32() & 0xFFFF;
            const pid = args[1].toInt32() & 0xFFFF;
            emitEvent({
                type: 'info',
                layer: mod.name,
                func: 'hid_enumerate',
                vid: hexId(vid),
                pid: hexId(pid)
            });
        }
    });

    attachUnique(mod.findExportByName('hid_open'), `${mod.name}!hid_open`, {
        onEnter(args) {
            this.vid = args[0].toInt32() & 0xFFFF;
            this.pid = args[1].toInt32() & 0xFFFF;
            this.serial = safeReadUtf16(args[2]);
        },
        onLeave(retval) {
            if (retval.isNull()) return;
            const hKey = retval.toString();
            const info = { path: `<hid_open:${this.serial || ''}>`, vid: this.vid, pid: this.pid, mi: null, col: null };
            hidapiHandles.set(hKey, info);
            if (matchesFilter(info)) {
                emitEvent({
                    type: 'device',
                    layer: mod.name,
                    func: 'hid_open',
                    handle: hKey,
                    vid: hexId(this.vid),
                    pid: hexId(this.pid),
                    serial: this.serial
                });
            }
        }
    });

    attachUnique(mod.findExportByName('hid_open_path'), `${mod.name}!hid_open_path`, {
        onEnter(args) {
            this.path = safeReadAnsi(args[0]);
        },
        onLeave(retval) {
            if (retval.isNull()) return;
            const hKey = retval.toString();
            const info = parseDevicePath(this.path);
            hidapiHandles.set(hKey, info);
            if (matchesFilter(info)) {
                emitEvent({
                    type: 'device',
                    layer: mod.name,
                    func: 'hid_open_path',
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

    attachUnique(mod.findExportByName('hid_close'), `${mod.name}!hid_close`, {
        onEnter(args) {
            hidapiHandles.delete(args[0].toString());
        }
    });

    attachUnique(mod.findExportByName('hid_write'), `${mod.name}!hid_write`, {
        onEnter(args) {
            this.hKey = args[0].toString();
            this.info = hidapiHandles.get(this.hKey) || null;
            this.len = args[2].toInt32();
            this.bytes = safeReadBytes(args[1], this.len);
        },
        onLeave(retval) {
            const ret = retval.toInt32();
            emitPacket(mod.name, 'hid_write', 'OUT', this.hKey, this.info, this.bytes, this.len, ret >= 0, { actualLength: ret });
        }
    });

    attachUnique(mod.findExportByName('hid_send_feature_report'), `${mod.name}!hid_send_feature_report`, {
        onEnter(args) {
            this.hKey = args[0].toString();
            this.info = hidapiHandles.get(this.hKey) || null;
            this.len = args[2].toInt32();
            this.bytes = safeReadBytes(args[1], this.len);
        },
        onLeave(retval) {
            const ret = retval.toInt32();
            emitPacket(mod.name, 'hid_send_feature_report', 'FEATURE_SET', this.hKey, this.info, this.bytes, this.len, ret >= 0, { actualLength: ret });
        }
    });

    ['hid_read', 'hid_read_timeout', 'hid_get_feature_report'].forEach(fnName => {
        const dir = fnName === 'hid_get_feature_report' ? 'FEATURE_GET' : 'IN';
        attachUnique(mod.findExportByName(fnName), `${mod.name}!${fnName}`, {
            onEnter(args) {
                this.hKey = args[0].toString();
                this.info = hidapiHandles.get(this.hKey) || null;
                this.buf = args[1];
                this.len = args[2].toInt32();
                this.reqReportId = null;
                if (fnName === 'hid_get_feature_report' && !this.buf.isNull() && this.len > 0) {
                    try {
                        this.reqReportId = '0x' + this.buf.readU8().toString(16).toUpperCase().padStart(2, '0');
                    } catch (_e) {}
                }
            },
            onLeave(retval) {
                const ret = retval.toInt32();
                if (ret <= 0 && !config.emitEmptyReads) return;
                const bytes = ret > 0 ? safeReadBytes(this.buf, ret) : null;
                emitPacket(
                    mod.name, fnName, dir,
                    this.hKey, this.info, bytes, this.len, ret >= 0,
                    this.reqReportId ? { actualLength: ret, requestedReportId: this.reqReportId } : { actualLength: ret }
                );
            }
        });
    });

    return true;
}

function attachGenericExportTrace(modName, exp, maxPreviewBytes) {
    return attachUnique(exp.address, `${modName}!${exp.name}`, {
        onEnter(args) {
            const argList = [];
            for (let j = 0; j < 4; j++) {
                const a = args[j];
                const entry = { idx: j, val: a.toString() };
                if (isReadablePtr(a)) {
                    const ab = safeReadBytes(a, maxPreviewBytes);
                    if (ab) entry.hex = bufferToHexAndAscii(ab).hex;
                }
                argList.push(entry);
            }
            emitEvent({
                type: 'dll_call',
                layer: modName,
                func: exp.name,
                phase: 'enter',
                args: argList
            });
        },
        onLeave(retval) {
            emitEvent({
                type: 'dll_call',
                layer: modName,
                func: exp.name,
                phase: 'leave',
                retval: retval.toString()
            });
        }
    });
}

function installOemDllHooks(modName) {
    const mod = findModuleCI(modName);
    if (!mod) return 0;
    const key = mod.name.toLowerCase();
    if (watchedDlls.has(key)) return 0;
    watchedDlls.add(key);

    let count = 0;
    const exports = mod.enumerateExports();
    for (let i = 0; i < exports.length; i++) {
        const exp = exports[i];
        if (exp.type !== 'function' || !OEM_EXPORT_RE.test(exp.name)) continue;
        if (attachGenericExportTrace(mod.name, exp, 64)) count++;
    }
    return count;
}

function scanLoadedModules() {
    installHidDllHooks();
    if (!config.includeDll) return;
    const mods = Process.enumerateModules();
    for (let i = 0; i < mods.length; i++) {
        const name = mods[i].name.toLowerCase();
        if (name === 'hidapi.dll' || name.indexOf('hidapi') !== -1) {
            installHidapiHooks(mods[i].name);
        } else if (name.indexOf('hiddriver') !== -1) {
            installOemDllHooks(mods[i].name);
        }
    }
}

function installLoadLibraryWatcher() {
    ['LoadLibraryW', 'LoadLibraryExW', 'LoadLibraryA', 'LoadLibraryExA'].forEach(fnName => {
        const isWide = fnName.endsWith('W');
        attachUnique(findExport('kernel32.dll', fnName), `kernel32!${fnName}`, {
            onEnter(args) {
                this.name = isWide ? safeReadUtf16(args[0]) : safeReadAnsi(args[0]);
            },
            onLeave(retval) {
                if (retval.isNull() || !this.name) return;
                if (INTERESTING_DLL_RE.test(this.name)) {
                    emitEvent({
                        type: 'module_load',
                        func: fnName,
                        name: this.name,
                        base: retval.toString()
                    });
                    scanLoadedModules();
                }
            }
        });
    });
}
