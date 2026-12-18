// Exposes RPC controls to Python and starts hooks when loaded alone.

rpc.exports = {
    ping() {
        return { ok: true, fridaVersion: Frida.version, arch: Process.arch, pid: Process.id };
    },

    configure(opts) {
        if (opts && typeof opts === 'object') {
            if ('vidFilter' in opts) config.vidFilter = opts.vidFilter;
            if ('pidFilter' in opts) config.pidFilter = opts.pidFilter;
            if ('includeDll' in opts) config.includeDll = Boolean(opts.includeDll);
            if ('includeIoctl' in opts) config.includeIoctl = Boolean(opts.includeIoctl);
            if ('maxBytes' in opts && opts.maxBytes > 0) config.maxBytes = opts.maxBytes;
            if ('emitEmptyReads' in opts) config.emitEmptyReads = Boolean(opts.emitEmptyReads);
        }
        installKernel32Hooks();
        installLoadLibraryWatcher();
        scanLoadedModules();
        return {
            hookCount: hookedLabels.length,
            hooks: hookedLabels,
            config: config
        };
    },

    enumerateModules() {
        return Process.enumerateModules().map(m => ({
            name: m.name,
            base: m.base.toString(),
            size: m.size,
            path: m.path,
            interesting: INTERESTING_DLL_RE.test(m.name)
        }));
    },

    enumerateExports(moduleName) {
        const mod = findModuleCI(moduleName);
        if (!mod) return { found: false, module: moduleName, exports: [] };
        return {
            found: true,
            module: mod.name,
            base: mod.base.toString(),
            path: mod.path,
            exports: mod.enumerateExports().map(e => ({
                name: e.name,
                type: e.type,
                address: e.address.toString(),
                offset: e.address.sub(mod.base).toString()
            }))
        };
    },

    traceModuleExports(moduleName, excludePatterns) {
        const mod = findModuleCI(moduleName);
        if (!mod) return { found: false, hooked: 0, module: moduleName };
        const excludes = (excludePatterns || []).map(p => new RegExp(p, 'i'));
        let count = 0;
        const exps = mod.enumerateExports();
        for (let i = 0; i < exps.length; i++) {
            const exp = exps[i];
            if (exp.type !== 'function') continue;
            if (excludes.some(re => re.test(exp.name))) continue;
            if (attachGenericExportTrace(mod.name, exp, 32)) count++;
        }
        return { found: true, module: mod.name, hooked: count };
    },

    getStatus() {
        return {
            fridaVersion: Frida.version,
            pid: Process.id,
            arch: Process.arch,
            hookCount: hookedLabels.length,
            hooks: hookedLabels,
            hidHandles: Array.from(hidHandles.entries()),
            hidapiHandles: Array.from(hidapiHandles.entries())
        };
    }
};

emitEvent({
    type: 'ready',
    fridaVersion: Frida.version,
    pid: Process.id,
    arch: Process.arch
});

// Allow Python to configure filters before hooks start.
if (!globalThis.__HID_MONITOR_DELAY_INIT__) {
    installKernel32Hooks();
    installLoadLibraryWatcher();
    scanLoadedModules();
    emitEvent({
        type: 'info',
        layer: 'agent',
        func: 'init',
        value: `Installed ${hookedLabels.length} hook(s)`
    });
}
