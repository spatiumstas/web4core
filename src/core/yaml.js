function toYamlScalar(value, key) {
    if (value === null || value === undefined) return '';
    if (typeof value === 'boolean') return value ? 'true' : 'false';
    if (typeof value === 'number') return String(value);
    const s = String(value);
    if (key === 'exclude-filter') return JSON.stringify(s);
    if (key === 'grpc-service-name') {
        return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
    }
    if (/^[A-Za-z0-9_.:@#\-]+$/.test(s)) return s;
    return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
}

function toYamlRequestHeaders(headers, indent) {
    const space = '  '.repeat(indent);
    return Object.entries(headers).flatMap(([name, values]) => {
        if (values === undefined) return [];
        const plainName = /^[A-Za-z_][A-Za-z0-9_-]*$/.test(name)
            && !/^(?:null|true|false|y|n|yes|no|on|off)$/i.test(name);
        const key = plainName ? name : JSON.stringify(name);
        const items = Array.isArray(values) ? values : [values];
        return [space + key + ':', ...items.map(value => space + '  - ' + JSON.stringify(String(value ?? '')))];
    }).join('\n');
}

function toYAML(obj, indent = 0, context = '') {
    const space = '  '.repeat(indent);
    if (Array.isArray(obj)) {
        return obj.map(item => {
            if (item && typeof item === 'object') {
                const body = toYAML(item, indent + 1);
                const lines = body.split('\n');
                const indentPrefix = '  '.repeat(indent + 1);
                const firstLine = (lines[0] || '').replace(new RegExp('^' + indentPrefix), '');
                const rest = lines.slice(1).join('\n');
                return space + '- ' + firstLine + (rest ? '\n' + rest : '');
            }
            return space + '- ' + toYamlScalar(item, null);
        }).join('\n');
    }
    if (obj && typeof obj === 'object') {
        const lines = [];
        const comments = (obj.__comments && typeof obj.__comments === 'object') ? obj.__comments : null;
        for (const [k, v] of Object.entries(obj)) {
            if (v === undefined) continue;
            if (k === '__comments') continue;
            if (v && typeof v === 'object') {
                // Request headers are user data, including names such as __comments.
                const child = context === 'provider' && k === 'header'
                    ? toYamlRequestHeaders(v, indent + 1)
                    : toYAML(v, indent + 1, context === 'providers' ? 'provider' : '');
                lines.push(space + k + ':');
                if (child) {
                    lines.push(child);
                }
            } else {
                lines.push(space + k + ': ' + toYamlScalar(v, k));
                if (comments && typeof comments[k] === 'string' && comments[k].trim()) {
                    lines.push(space + '# ' + comments[k].trim());
                }
            }
        }
        return lines.join('\n');
    }
    return space + toYamlScalar(obj, null);
}

function upsertSection(lines, key, sectionYaml) {
    const findSection = () => {
        const start = lines.findIndex(l => new RegExp('^' + key + '\\s*:\\s*$', 'i').test(l));
        if (start === -1) return { start: -1, end: -1 };
        let end = start + 1;
        while (end < lines.length) {
            if (/^[^\s#][^:]*:\s*/.test(lines[end])) break;
            end++;
        }
        return { start, end };
    };

    const { start, end } = findSection();

    const inject = [
        key + ':',
        ...toYAML(sectionYaml, 1, key === 'proxy-providers' ? 'providers' : '').split('\n'),
        ''
    ];

    if (start === -1) {
        if (lines.length && lines.at(-1) !== '') lines.push('');
        lines.push(...inject);
    } else {
        lines.splice(start, end - start, ...inject);
    }
}

function overlayMihomoYaml(baseYamlText, proxies, groups, providers, rules, listeners) {
    const text = (baseYamlText || '').replace(/\r\n/g, '\n');
    const lines = text.split('\n');

    if (Array.isArray(proxies) && proxies.length > 0) {
        upsertSection(lines, 'proxies', proxies);
    }

    if (Array.isArray(groups) && groups.length > 0) {
        upsertSection(lines, 'proxy-groups', groups);
    }

    if (providers && typeof providers === 'object' && Object.keys(providers).length > 0) {
        upsertSection(lines, 'proxy-providers', providers);
    }

    if (Array.isArray(rules) && rules.length > 0) {
        upsertSection(lines, 'rules', rules);
    }

    if (Array.isArray(listeners) && listeners.length > 0) {
        upsertSection(lines, 'listeners', listeners);

        const hasSocksListener = listeners.some(
            l => l && typeof l === 'object' && String(l.type || '').toLowerCase() === 'socks'
        );

        if (hasSocksListener) {
            const mixedPortIndex = lines.findIndex(l => /^mixed-port\s*:/i.test(l));
            if (mixedPortIndex !== -1) {
                lines.splice(mixedPortIndex, 1);
            }
        }
    }
    return lines.join('\n');
}

const MIHOMO_DEFAULT_TEMPLATE = [
    'mixed-port: 7890',
    'allow-lan: false',
    'tcp-concurrent: true',
    'mode: rule',
    'log-level: info',
    'ipv6: false',
    'external-controller: 0.0.0.0:9090',
    'external-ui: ui',
    'external-ui-url: https://github.com/MetaCubeX/metacubexd/releases/latest/download/compressed-dist.tgz',
    'secret: ',
    'unified-delay: true',
    'profile:',
    '  store-selected: true',
    '  store-fake-ip: true',
    '',
    'proxy-groups:',
    'rules:',
    '  - "MATCH,GLOBAL"'
].join('\n');

const MIHOMO_TUN_STACKS = new Set(['gvisor', 'system', 'mixed', 'mips']);

function resolveMihomoTunStack(tunOpt) {
    const raw = tunOpt && typeof tunOpt === 'object' ? tunOpt.stack : '';
    const stack = String(raw || 'gvisor').trim().toLowerCase();
    if (!MIHOMO_TUN_STACKS.has(stack)) {
        throw new Error(`Mihomo: invalid TUN stack "${stack}"`);
    }
    return stack;
}

function buildMihomoYaml(proxies, groups, providers, rules, listeners, opts) {
    opts = opts || {};
    const addSocks = opts.addSocks !== false;
    const tunOpt = opts.tun;
    const perProxyGroupName = (name) => `🔒 ${name}`;
    let template = MIHOMO_DEFAULT_TEMPLATE;
    if (!addSocks) {
        template = template
            .split('\n')
            .filter(line => !/^mixed-port\s*:/i.test(line))
            .join('\n');
    }
    if (tunOpt) {
        const lines = template.split('\n');
        const proxiesIndex = lines.findIndex(l => /^proxy-groups\s*:/i.test(l));
        const mode = (tunOpt && typeof tunOpt === 'object' && tunOpt.mode) ? String(tunOpt.mode) : 'tun';
        const stack = resolveMihomoTunStack(tunOpt);
        if (mode === 'listeners') {
            const buildTunListener = (idx, proxyName) => {
                const offset = idx * 4 + 1;
                const oct3 = Math.floor(offset / 256);
                const oct4 = offset % 256;
                const inet4 = `198.19.${oct3}.${oct4}/30`;
                const out = {
                    name: `mihomo-tun-${idx + 1}`,
                    type: 'tun',
                    device: `mitun${idx}`,
                    stack,
                    'auto-route': false,
                    'auto-detect-interface': false,
                    'inet4-address': [inet4],
                };
                if (proxyName) out.proxy = proxyName;
                return out;
            };

            const tunListeners = [];
            const proxyList = Array.isArray(proxies) ? proxies : [];
            const providerKeys = (providers && typeof providers === 'object') ? Object.keys(providers) : [];
            const hasGroup = (name) => Array.isArray(groups) && groups.some(g => g && g.name === name);

            const targets = [];
            if (providerKeys.length > 0) {
                providerKeys.forEach(pn => {
                    const groupName = `SUB-${pn}`;
                    if (pn && hasGroup(groupName)) {
                        targets.push(groupName);
                    }
                });
                if (targets.length === 0 && providerKeys.length === 1) {
                    const fastestGroup = Array.isArray(groups)
                        ? groups.find(g => g?.type === 'url-test' && Array.isArray(g.use))
                        : null;
                    const name = (fastestGroup && fastestGroup.name) ? fastestGroup.name : 'PROXY';
                    targets.push(name);
                }
                proxyList.forEach(p => {
                    const proxyName = p?.name;
                    const targetName = proxyName && hasGroup(perProxyGroupName(proxyName))
                        ? perProxyGroupName(proxyName)
                        : proxyName;
                    if (targetName) targets.push(targetName);
                });
            } else {
                proxyList.forEach(p => {
                    const proxyName = p?.name;
                    const targetName = proxyName && hasGroup(perProxyGroupName(proxyName))
                        ? perProxyGroupName(proxyName)
                        : proxyName;
                    if (targetName) targets.push(targetName);
                });
            }

            targets.forEach((name, idx) => {
                tunListeners.push(buildTunListener(idx, name));
            });

            const merged = Array.isArray(listeners) ? listeners.slice() : [];
            merged.push(...tunListeners);
            listeners = merged;
        } else {
            const tun = {
                enable: true,
                stack,
                'auto-route': false,
                'auto-detect-interface': true,
                device: 'mitun0',
            };
            const inject = [
                'tun:',
                ...toYAML(tun, 1).split('\n'),
                ''
            ];
            if (proxiesIndex !== -1) {
                lines.splice(proxiesIndex, 0, ...inject);
            } else {
                lines.push(...inject);
            }
            template = lines.join('\n');
        }
    }
    return overlayMihomoYaml(template, proxies, groups, providers, rules, listeners);
}

export {
    buildMihomoYaml,
};
