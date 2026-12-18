// Provides safe memory, Frida version, and event helpers for all hooks.

function findModuleCI(name) {
    if (!name) return null;
    const direct = Process.findModuleByName(name);
    if (direct) return direct;
    const target = name.toLowerCase();
    const mods = Process.enumerateModules();
    for (let i = 0; i < mods.length; i++) {
        if (mods[i].name.toLowerCase() === target) {
            return mods[i];
        }
    }
    return null;
}

function findExport(modName, exportName) {
    try {
        if (!modName) {
            if (typeof Module.findGlobalExportByName === 'function') {
                return Module.findGlobalExportByName(exportName);
            }
            if (typeof Module.findExportByName === 'function') {
                return Module.findExportByName(null, exportName);
            }
            return null;
        }
        const mod = findModuleCI(modName);
        if (mod && typeof mod.findExportByName === 'function') {
            return mod.findExportByName(exportName);
        }
        if (typeof Module.findExportByName === 'function') {
            return Module.findExportByName(modName, exportName);
        }
    } catch (_e) {
        return null;
    }
    return null;
}

function attachUnique(addr, label, callbacks) {
    if (!addr || addr.isNull()) return false;
    const key = addr.toString();
    if (hookedAddrs.has(key)) return false;
    try {
        Interceptor.attach(addr, callbacks);
        hookedAddrs.add(key);
        hookedLabels.push(label);
        return true;
    } catch (e) {
        emitEvent({
            type: 'warn',
            message: `Failed to attach ${label} @ ${key}: ${e.message}`
        });
        return false;
    }
}

function emitEvent(payload) {
    payload.ts = Date.now() / 1000.0;
    send(payload);
}

function isInvalidHandle(h) {
    if (!h || h.isNull()) return true;
    const s = h.toString().toLowerCase();
    return s === '0xffffffffffffffff' || s === '0xffffffff' || s === '0x0';
}

function parseDevicePath(path) {
    const info = { path: path || '', vid: null, pid: null, mi: null, col: null, version: null };
    if (!path) return info;
    const mVid = path.match(/vid_([0-9a-f]{4})/i);
    const mPid = path.match(/pid_([0-9a-f]{4})/i);
    const mMi = path.match(/mi_([0-9a-f]{2})/i);
    const mCol = path.match(/col([0-9a-f]{2})/i);
    if (mVid) info.vid = parseInt(mVid[1], 16);
    if (mPid) info.pid = parseInt(mPid[1], 16);
    if (mMi) info.mi = parseInt(mMi[1], 16);
    if (mCol) info.col = parseInt(mCol[1], 16);
    return info;
}

function isHidPath(path) {
    if (!path) return false;
    return /hid#|vid_[0-9a-f]{4}&pid_[0-9a-f]{4}/i.test(path);
}

function matchesFilter(info) {
    if (config.vidFilter !== null && (!info || info.vid !== config.vidFilter)) {
        return false;
    }
    if (config.pidFilter !== null && (!info || info.pid !== config.pidFilter)) {
        return false;
    }
    return true;
}

function hexId(val) {
    if (val === null || val === undefined) return null;
    return '0x' + val.toString(16).toUpperCase().padStart(4, '0');
}

function bufferToHexAndAscii(ab) {
    if (!ab) return { hex: '', ascii: '', reportId: null };
    const u8 = new Uint8Array(ab);
    const hexParts = new Array(u8.length);
    let ascii = '';
    for (let i = 0; i < u8.length; i++) {
        const b = u8[i];
        hexParts[i] = b.toString(16).toUpperCase().padStart(2, '0');
        ascii += (b >= 0x20 && b <= 0x7E) ? String.fromCharCode(b) : '.';
    }
    return {
        hex: hexParts.join(' '),
        ascii: ascii,
        reportId: u8.length > 0 ? u8[0] : null
    };
}

function safeReadBytes(p, len) {
    if (!p || p.isNull() || len <= 0) return null;
    const capped = Math.min(len, config.maxBytes);
    try {
        return p.readByteArray(capped);
    } catch (_e) {
        return null;
    }
}

function safeReadUtf16(p) {
    if (!p || p.isNull()) return '';
    try {
        return p.readUtf16String() || '';
    } catch (_e) {
        return '';
    }
}

function safeReadAnsi(p) {
    if (!p || p.isNull()) return '';
    try {
        return p.readAnsiString() || '';
    } catch (_e) {
        return '';
    }
}

function safeReadU32(p) {
    if (!p || p.isNull()) return null;
    try {
        return p.readU32();
    } catch (_e) {
        return null;
    }
}

function isReadablePtr(p) {
    if (!p || p.isNull()) return false;
    try {
        const range = Process.findRangeByAddress(p);
        return range !== null && range.protection.indexOf('r') !== -1;
    } catch (_e) {
        return false;
    }
}

function getOrCreateHidInfo(handle) {
    const hKey = handle.toString();
    if (!hidHandles.has(hKey)) {
        hidHandles.set(hKey, { path: '<unknown-hid>', vid: null, pid: null, mi: null, col: null, version: null });
    }
    return hidHandles.get(hKey);
}

function emitPacket(layer, func, direction, handleStr, info, ab, requestedLen, ok, extra) {
    if (!matchesFilter(info)) return;
    const parsed = bufferToHexAndAscii(ab);
    const ev = {
        type: 'packet',
        layer: layer,
        func: func,
        direction: direction,
        handle: handleStr,
        device: info ? info.path : null,
        vid: info ? hexId(info.vid) : null,
        pid: info ? hexId(info.pid) : null,
        mi: info && info.mi !== null ? info.mi : null,
        col: info && info.col !== null ? info.col : null,
        reportId: parsed.reportId !== null
            ? '0x' + parsed.reportId.toString(16).toUpperCase().padStart(2, '0')
            : null,
        length: ab ? ab.byteLength : 0,
        requestedLength: requestedLen,
        ok: ok,
        dataHex: parsed.hex,
        ascii: parsed.ascii
    };
    if (extra) {
        Object.assign(ev, extra);
    }
    emitEvent(ev);
}
