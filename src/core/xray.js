import { asInt, decodeBase64Url, URLTEST, URLTEST_INTERVAL } from '../main.js';

function buildXrayOutbound(bean) {
    const s = bean.stream || {};
    const network = s.network || 'tcp';
    let streamSettings = {network: (network === 'http' || network === 'h2') ? 'xhttp' : network};
    const applyXrayEch = (tlsSettings, ech) => {
        if (!tlsSettings || !ech) return;
        if (ech.configList) tlsSettings.echConfigList = ech.configList;
    };
    const normalizeTcpMask = (mask) => {
        if (!mask || typeof mask !== 'object') return mask;
        if (String(mask.type || '').toLowerCase() === 'fragment' && mask.settings && typeof mask.settings === 'object') {
            const st = { ...mask.settings };
            // Xray FragmentMask expects `delay`, while some VLESS links pass legacy `interval`
            if (st.delay === undefined && st.delays === undefined && st.interval !== undefined) {
                st.delay = st.interval;
                delete st.interval;
            }
            return { ...mask, settings: st };
        }
        return mask;
    };
    const applyFinalmask = (streamSettingsTarget, source) => {
        if (!streamSettingsTarget || !source || typeof source !== 'object') return;
        const fm = source.finalmask;
        if (!fm || typeof fm !== 'object') return;
        const out = {};
        if (Array.isArray(fm.tcp) && fm.tcp.length) out.tcp = fm.tcp.map(normalizeTcpMask);
        if (Array.isArray(fm.udp) && fm.udp.length) out.udp = fm.udp;
        if (fm.quicParams && typeof fm.quicParams === 'object' && Object.keys(fm.quicParams).length) {
            const qp = { ...fm.quicParams };
            if (qp.bbrProfile && !['conservative', 'standard', 'aggressive'].includes(String(qp.bbrProfile).toLowerCase())) {
                delete qp.bbrProfile;
            }
            if (Object.keys(qp).length) out.quicParams = qp;
        }
        if (Object.keys(out).length) streamSettingsTarget.finalmask = out;
    };
    const put = (obj, key, value, check) => {
        const ok = check || ((v) => v !== '' && v !== undefined && v !== null);
        if (ok(value)) obj[key] = value;
    };
    const buildXmuxSettings = (xmux) => {
        if (!xmux || typeof xmux !== 'object') return null;
        const out = {};
        if (xmux.max_concurrency !== '' && xmux.max_concurrency !== undefined && xmux.max_concurrency !== null) {
            put(out, 'maxConcurrency', xmux.max_concurrency);
        } else {
            put(out, 'maxConnections', xmux.max_connections);
        }
        put(out, 'cMaxReuseTimes', xmux.c_max_reuse_times);
        put(out, 'hMaxRequestTimes', xmux.h_max_request_times);
        put(out, 'hMaxReusableSecs', xmux.h_max_reusable_secs);
        put(out, 'hKeepAlivePeriod', xmux.h_keep_alive_period, (v) => Number.isFinite(v) && v > 0);
        return Object.keys(out).length ? out : null;
    };
    const applyXhttpExtrasFromStream = (xhttpSettings, source) => {
        if (!xhttpSettings || !source || typeof source !== 'object') return;
        put(xhttpSettings, 'xPaddingBytes', source.xhttpXPaddingBytes);
        if (source.xhttpNoGrpcHeader === true) xhttpSettings.noGRPCHeader = true;
        if (typeof source.xhttpXPaddingObfsMode === 'boolean') xhttpSettings.xPaddingObfsMode = source.xhttpXPaddingObfsMode;
        [
            ['xPaddingKey', 'xhttpXPaddingKey'],
            ['xPaddingHeader', 'xhttpXPaddingHeader'],
            ['xPaddingPlacement', 'xhttpXPaddingPlacement'],
            ['xPaddingMethod', 'xhttpXPaddingMethod'],
            ['uplinkHTTPMethod', 'xhttpUplinkHttpMethod'],
            ['sessionIDPlacement', 'xhttpSessionPlacement'],
            ['sessionIDKey', 'xhttpSessionKey'],
            ['seqPlacement', 'xhttpSeqPlacement'],
            ['seqKey', 'xhttpSeqKey'],
            ['uplinkDataPlacement', 'xhttpUplinkDataPlacement'],
            ['uplinkDataKey', 'xhttpUplinkDataKey'],
            ['scMaxEachPostBytes', 'xhttpScMaxEachPostBytes'],
            ['scMinPostsIntervalMs', 'xhttpScMinPostsIntervalMs']
        ].forEach(([dst, src]) => put(xhttpSettings, dst, source[src]));
        if (source.xhttpSessionTable && Number.isFinite(source.xhttpSessionLength) && source.xhttpSessionLength > 0) {
            xhttpSettings.sessionIDTable = source.xhttpSessionTable;
            xhttpSettings.sessionIDLength = source.xhttpSessionLength;
        }
        if (source.xhttpNoSseHeader === true) xhttpSettings.noSSEHeader = true;
        put(xhttpSettings, 'scMaxBufferedPosts', source.xhttpScMaxBufferedPosts, (v) => Number.isFinite(v) && v > 0);
        put(xhttpSettings, 'scStreamUpServerSecs', source.xhttpScStreamUpServerSecs);
        put(xhttpSettings, 'serverMaxHeaderBytes', source.xhttpServerMaxHeaderBytes, (v) => Number.isFinite(v) && v > 0);
        put(xhttpSettings, 'uplinkChunkSize', source.xhttpUplinkChunkSize, (v) => Number.isFinite(v) && v > 0);
    };
    const buildDownloadSettings = (download, security, tlsSettings, realitySettings) => {
        if (!download || typeof download !== 'object') return null;
        const dx = download.xmux || {};
        const hasExplicitDownload = !!(
            download.host ||
            download.path ||
            download.mode ||
            download.headers ||
            download.x_padding_bytes ||
            download.no_sse_header ||
            download.sc_max_each_post_bytes ||
            download.sc_min_posts_interval_ms ||
            download.sc_stream_up_server_secs ||
            download.sc_max_buffered_posts ||
            download.server_max_header_bytes ||
            download.server ||
            download.server_port ||
            dx.max_concurrency ||
            dx.max_connections ||
            dx.c_max_reuse_times ||
            dx.h_max_request_times ||
            dx.h_max_reusable_secs ||
            dx.h_keep_alive_period
        );
        if (!hasExplicitDownload) return null;
        const address = download.server || bean.host;
        const port = download.server_port || bean.port || 0;
        if (!address || !port) return null;
        const xhttpSettings = {};
        if (download.host) xhttpSettings.host = download.host;
        if (download.path) xhttpSettings.path = download.path;
        if (download.mode) xhttpSettings.mode = download.mode;
        if (download.headers && typeof download.headers === 'object' && Object.keys(download.headers).length) {
            xhttpSettings.headers = download.headers;
        }
        if (download.x_padding_bytes) xhttpSettings.xPaddingBytes = download.x_padding_bytes;
        if (download.no_sse_header === true || download.no_sse_header === 'true' || download.no_sse_header === '1') {
            xhttpSettings.noSSEHeader = true;
        }
        if (download.sc_max_each_post_bytes) xhttpSettings.scMaxEachPostBytes = download.sc_max_each_post_bytes;
        if (download.sc_min_posts_interval_ms) xhttpSettings.scMinPostsIntervalMs = download.sc_min_posts_interval_ms;
        if (download.sc_stream_up_server_secs) xhttpSettings.scStreamUpServerSecs = download.sc_stream_up_server_secs;
        if (download.sc_max_buffered_posts) xhttpSettings.scMaxBufferedPosts = download.sc_max_buffered_posts;
        if (download.server_max_header_bytes) xhttpSettings.serverMaxHeaderBytes = download.server_max_header_bytes;
        const downloadXmux = buildXmuxSettings(dx);
        if (downloadXmux) xhttpSettings.xmux = downloadXmux;
        const config = {
            address,
            port,
            network: 'xhttp',
            xhttpSettings
        };
        const dlSec = String(download.security || '').toLowerCase() || security;
        if (dlSec === 'tls') {
            const dlTls = { ...(tlsSettings || {}) };
            if (download.servername) dlTls.serverName = download.servername;
            if (download.client_fingerprint) dlTls.fingerprint = download.client_fingerprint;
            if (Array.isArray(download.alpn) && download.alpn.length) dlTls.alpn = download.alpn;
            if (Object.keys(dlTls).length) {
                config.security = 'tls';
                config.tlsSettings = dlTls;
            }
        } else if (dlSec === 'reality') {
            const dlReality = { ...(realitySettings || { show: false }) };
            const dr = download.reality || {};
            if (dr.pbk || dr.public_key) dlReality.publicKey = dr.pbk || dr.public_key;
            if (dr.sid || dr.short_id) dlReality.shortId = dr.sid || dr.short_id;
            if (download.servername) dlReality.serverName = download.servername;
            if (download.client_fingerprint) dlReality.fingerprint = download.client_fingerprint;
            if (dlReality.publicKey) {
                config.security = 'reality';
                config.realitySettings = dlReality;
            }
        }
        return config;
    };

    if (bean.proto === 'hy2') {
        const h = bean.hysteria2 || {};
        const alpn = (h.alpn || '').split(',').map(x => x.trim()).filter(Boolean);
        streamSettings = {
            network: 'hysteria',
            security: 'tls',
            tlsSettings: {
                serverName: h.sni || undefined,
                alpn: alpn.length ? alpn : undefined,
                pinnedPeerCertSha256: (h.pinnedPeerCertSha256 || '').trim() || undefined,
                verifyPeerCertByName: (h.verifyPeerCertByName || '').trim() || undefined,
            },
            hysteriaSettings: {
                version: 2,
                auth: bean.auth?.password || '',
            }
        };
        applyFinalmask(streamSettings, h);
        if (h.obfsPassword) {
            const existingUdp = Array.isArray(streamSettings.finalmask?.udp) ? streamSettings.finalmask.udp : [];
            if (!existingUdp.some(m => m && String(m.type || '').toLowerCase() === 'salamander')) {
                const salSettings = { password: h.obfsPassword };
                if (Number.isFinite(h.obfsMinPacketSize) && h.obfsMinPacketSize > 0 && Number.isFinite(h.obfsMaxPacketSize) && h.obfsMaxPacketSize >= h.obfsMinPacketSize) {
                    salSettings.packetSize = `${h.obfsMinPacketSize}-${h.obfsMaxPacketSize}`;
                }
                streamSettings.finalmask = {
                    ...(streamSettings.finalmask || {}),
                    udp: [{ type: 'salamander', settings: salSettings }, ...existingUdp]
                };
            }
        }
        applyXrayEch(streamSettings.tlsSettings, h.ech);
        if (streamSettings.tlsSettings) {
            if (!streamSettings.tlsSettings.serverName) delete streamSettings.tlsSettings.serverName;
            if (!streamSettings.tlsSettings.alpn) delete streamSettings.tlsSettings.alpn;
            if (!streamSettings.tlsSettings.pinnedPeerCertSha256) delete streamSettings.tlsSettings.pinnedPeerCertSha256;
            if (!streamSettings.tlsSettings.verifyPeerCertByName) delete streamSettings.tlsSettings.verifyPeerCertByName;
            if (!streamSettings.tlsSettings.echConfigList) delete streamSettings.tlsSettings.echConfigList;
            if (Object.keys(streamSettings.tlsSettings).length === 0) delete streamSettings.tlsSettings;
        }
    } else if (bean.proto === 'masque') {
        const mq = bean.masque || {};
        const warpAddress = [mq.ip, mq.ipv6].filter(Boolean);
        const masqueSettings = {};
        if (mq.privateKey || mq.publicKey || warpAddress.length) {
            masqueSettings.warp = {
                privateKey: mq.privateKey || '',
                publicKey: mq.publicKey || '',
                address: warpAddress,
            };
        }
        streamSettings = {
            network: 'masque',
            security: 'tls',
            tlsSettings: {
                serverName: mq.sni || undefined,
                verifyPeerCertByName: (mq.nameCertVerify || '').trim() || undefined,
            },
            masqueSettings,
        };
        if (!streamSettings.tlsSettings.serverName) delete streamSettings.tlsSettings.serverName;
        if (!streamSettings.tlsSettings.verifyPeerCertByName) delete streamSettings.tlsSettings.verifyPeerCertByName;
        if (Object.keys(streamSettings.tlsSettings).length === 0) delete streamSettings.tlsSettings;
    } else if (bean.proto === 'wireguard') {
        streamSettings = null;
    } else {
        const hasReality = !!(s.reality && s.reality.pbk);
        const sec = hasReality ? 'reality' : (s.security === 'tls' ? 'tls' : '');
        if (sec === 'tls') {
            streamSettings.security = 'tls';
            streamSettings.tlsSettings = {};
            if (s.sni) streamSettings.tlsSettings.serverName = s.sni;
            if (s.alpn && s.alpn.length) streamSettings.tlsSettings.alpn = s.alpn;
            if (s.fp) streamSettings.tlsSettings.fingerprint = s.fp;
            if (s.pinnedPeerCertSha256) streamSettings.tlsSettings.pinnedPeerCertSha256 = s.pinnedPeerCertSha256;
            if (s.verifyPeerCertByName) streamSettings.tlsSettings.verifyPeerCertByName = s.verifyPeerCertByName;
            applyXrayEch(streamSettings.tlsSettings, s.ech);
        } else if (sec === 'reality') {
            streamSettings.security = 'reality';
            streamSettings.realitySettings = {show: false, publicKey: s.reality.pbk};
            if (s.reality.sid) streamSettings.realitySettings.shortId = s.reality.sid;
            if (s.reality.spx) streamSettings.realitySettings.spiderX = s.reality.spx;
            if (s.reality.pqv) {
                const pqv = String(s.reality.pqv || '').trim();
                const decoded = decodeBase64Url(pqv);
                if (!decoded || decoded.length !== 1952) {
                    throw new Error('Xray REALITY pqv is invalid (expected base64url ML-DSA-65 public key)');
                }
                streamSettings.realitySettings.mldsa65Verify = pqv;
            }
            if (s.sni) streamSettings.realitySettings.serverName = s.sni;
            if (s.fp) streamSettings.realitySettings.fingerprint = s.fp;
        }
        if (streamSettings.network === 'ws') {
            streamSettings.wsSettings = {};
            if (s.host) streamSettings.wsSettings.host = s.host;
            let wsPath = s.path || '';
            if (s.wsEarlyData) {
                let ed = 0;
                if (typeof s.wsEarlyData === 'object') {
                    ed = asInt(s.wsEarlyData.max_early_data ?? s.wsEarlyData.maxEarlyData, 0);
                } else {
                    ed = asInt(s.wsEarlyData, 0);
                }
                if (ed > 0 && !/\bed=/.test(wsPath)) {
                    if (!wsPath) wsPath = '/';
                    wsPath += (wsPath.includes('?') ? '&' : '?') + `ed=${ed}`;
                }
            }
            if (wsPath) streamSettings.wsSettings.path = wsPath;
        } else if (streamSettings.network === 'xhttp') {
            streamSettings.xhttpSettings = {};
            if (s.host) streamSettings.xhttpSettings.host = s.host;
            if (s.path) streamSettings.xhttpSettings.path = s.path;
            if (s.xhttpMode) streamSettings.xhttpSettings.mode = s.xhttpMode; else streamSettings.xhttpSettings.mode = 'auto';
            applyXhttpExtrasFromStream(streamSettings.xhttpSettings, s);
            const xmuxSettings = buildXmuxSettings(s.xhttpXmux || {});
            if (xmuxSettings) streamSettings.xhttpSettings.xmux = xmuxSettings;
            const downloadSettings = buildDownloadSettings(s.xhttpDownload, sec, streamSettings.tlsSettings, streamSettings.realitySettings);
            if (downloadSettings) streamSettings.xhttpSettings.downloadSettings = downloadSettings;
        } else if (streamSettings.network === 'grpc') {
            streamSettings.grpcSettings = {};
            if (s.path) streamSettings.grpcSettings.serviceName = s.path;
            if (s.authority) streamSettings.grpcSettings.authority = s.authority;
            if (s.grpcUserAgent) streamSettings.grpcSettings.user_agent = s.grpcUserAgent;
        } else if (streamSettings.network === 'httpupgrade') {
            streamSettings.httpupgradeSettings = {};
            if (s.host) streamSettings.httpupgradeSettings.host = s.host;
            if (s.path) streamSettings.httpupgradeSettings.path = s.path;
        } else if (streamSettings.network === 'tcp' && s.headerType === 'http') {
            streamSettings.tcpSettings = {header: {type: 'http', request: {headers: {Host: s.host}}}};
            if (s.path) streamSettings.tcpSettings.header.request.path = [s.path];
        }
        if (streamSettings.network === 'xhttp' && streamSettings.tlsSettings && Array.isArray(streamSettings.tlsSettings.alpn)) {
            streamSettings.tlsSettings.alpn = streamSettings.tlsSettings.alpn.filter(v => (v || '').toLowerCase() !== 'http/1.1');
            if (streamSettings.tlsSettings.alpn.length === 0) delete streamSettings.tlsSettings.alpn;
        }
        applyFinalmask(streamSettings, s);
    }
    let outbound = null;
    if (bean.proto === 'vmess') {
        outbound = {
            protocol: 'vmess',
            tag: (bean.name || 'vmess'),
            settings: {
                address: bean.host,
                port: bean.port,
                id: bean.auth.uuid,
                security: bean.auth.security || 'auto'
            }
        };
    } else if (bean.proto === 'vless') {
        const enc = (bean.auth && typeof bean.auth.encryption === 'string' && bean.auth.encryption.trim())
            ? bean.auth.encryption.trim()
            : 'none';
        const user = { id: bean.auth.uuid, encryption: enc };
        if (bean.auth.flow) user.flow = bean.auth.flow;
        outbound = {
            protocol: 'vless',
            tag: (bean.name || 'vless'),
            settings: { address: bean.host, port: bean.port, ...user }
        };
    } else if (bean.proto === 'trojan') outbound = {
        protocol: 'trojan',
        tag: (bean.name || 'trojan'),
        settings: { address: bean.host, port: bean.port, password: bean.auth.password }
    }; else if (bean.proto === 'ss') outbound = {
        protocol: 'shadowsocks',
        tag: (bean.name || 'ss'),
        settings: {
            address: bean.host,
            port: bean.port,
            method: bean.ss.method,
            password: bean.ss.password,
        }
    }; else if (bean.proto === 'socks' || bean.proto === 'http') {
        const s = { address: bean.host, port: bean.port };
        if (bean.socks?.username && bean.socks?.password) {
            s.user = bean.socks.username;
            s.pass = bean.socks.password;
        }
        outbound = { protocol: bean.proto, tag: (bean.name || bean.proto), settings: s };
    } else if (bean.proto === 'hy2') {
        outbound = {
            protocol: 'hysteria',
            tag: (bean.name || 'hy2'),
            settings: {
                version: 2,
                address: bean.host,
                port: bean.port || 443
            }
        };
    } else if (bean.proto === 'wireguard') {
        const wg = bean.wireguard || {};
        const formatEndpoint = (h, p) => {
            const host = String(h || '').trim();
            const addr = (host.includes(':') && !host.startsWith('[')) ? `[${host}]` : host;
            return `${addr}:${p || 51820}`;
        };
        const rawPeers = (Array.isArray(wg.peers) && wg.peers.length)
            ? wg.peers
            : [{ server: bean.host, port: bean.port, publicKey: wg.publicKey, preSharedKey: wg.preSharedKey, allowedIPs: wg.allowedIPs }];
        const peers = rawPeers.map((peer) => {
            const out = {
                publicKey: peer.publicKey || '',
                endpoint: formatEndpoint(peer.server || bean.host, peer.port || bean.port),
            };
            if (peer.preSharedKey) out.preSharedKey = peer.preSharedKey;
            if (Array.isArray(peer.allowedIPs) && peer.allowedIPs.length) out.allowedIPs = peer.allowedIPs;
            if (Number.isFinite(wg.persistentKeepalive) && wg.persistentKeepalive > 0) out.keepAlive = wg.persistentKeepalive;
            return out;
        });
        const address = (Array.isArray(wg.addresses) && wg.addresses.length)
            ? wg.addresses
            : [wg.ip, wg.ipv6].filter(Boolean);
        const settings = { secretKey: wg.privateKey || '', peers };
        if (address.length) settings.address = address;
        if (Number.isFinite(wg.mtu) && wg.mtu > 0) settings.mtu = wg.mtu;
        if (wg.reserved !== undefined) settings.reserved = wg.reserved;
        if (Array.isArray(wg.dns) && wg.dns.length) settings.remoteDNS = wg.dns;
        outbound = { protocol: 'wireguard', tag: (bean.name || 'wireguard'), settings };
    } else if (bean.proto === 'masque') {
        const mq = bean.masque || {};
        const settings = { address: bean.host, port: bean.port || 443 };
        if (Array.isArray(mq.dns) && mq.dns.length) settings.remoteDNS = mq.dns;
        outbound = { protocol: 'masque', tag: (bean.name || 'masque'), settings };
    } else if (bean.proto === 'tuic') {
        throw new Error(bean.proto + ' not supported in Xray');
    } else {
        throw new Error('Unknown protocol: ' + bean.proto);
    }
    if (streamSettings) outbound.streamSettings = streamSettings;
    return outbound;
}

function buildXrayTunInbounds(opts, outboundsCount) {
    const addTun = !!(opts && opts.addTun);
    if (!addTun) return [];
    if (!Number.isFinite(outboundsCount) || outboundsCount <= 0) return [];
    const enableBalancer = !!(opts && opts.enableBalancer);
    const count = (!enableBalancer && outboundsCount > 1) ? outboundsCount : 1;
    const ifaces = Array.from({ length: count }, (_, i) => `xraytun${i}`);
    const tunInbounds = [];

    for (let i = 0; i < ifaces.length; i++) {
        const name = ifaces[i] || 'xraytun0';
        const tag = `tun-in-${name}`;
        const inbound = {
            tag,
            port: 0,
            protocol: 'tun',
            settings: { name }
        };
        tunInbounds.push(inbound);
    }

    return tunInbounds;
}

function buildXrayConfig(outbounds, opts) {
    if (!Array.isArray(outbounds)) outbounds = [outbounds];
    const xraySocks = (opts && opts.addSocks === undefined) ? true : !!(opts && opts.addSocks);
    const probeUrl = (opts && typeof opts.urlTest === 'string' && opts.urlTest.trim()) ? opts.urlTest.trim() : URLTEST;
    if (outbounds.length === 1) {
        const config = {
            log: { loglevel: 'warning' },
            inbounds: xraySocks ? [{ tag: 'socks-in', port: 1080, listen: '127.0.0.1', protocol: 'socks', settings: { udp: true } }] : [],
            outbounds: [outbounds[0], { tag: 'direct', protocol: 'freedom' }, { tag: 'block', protocol: 'blackhole' }]
        };
        const tunInbounds = buildXrayTunInbounds(opts, outbounds.length);
        if (tunInbounds.length) {
            config.inbounds = [...tunInbounds, ...config.inbounds];
            config.routing = {
                rules: [{ inboundTag: tunInbounds.map(x => x.tag).filter(Boolean), outboundTag: outbounds[0].tag || 'proxy' }]
            };
        } else if (!xraySocks) {
            throw new Error('Xray: at least one inbound (TUN or SOCKS) is required');
        }
        return config;
    }
    const basePort = 1080;
    const enableBalancer = !!(opts && opts.enableBalancer);
    const tunInbounds = buildXrayTunInbounds(opts, outbounds.length);
    const inbounds = xraySocks
        ? (enableBalancer
            ? [{ tag: 'socks-in', port: basePort, listen: '127.0.0.1', protocol: 'socks', settings: { udp: true } }]
            : outbounds.map((ob, idx) => ({
                tag: `socks-in-${idx + 1}`,
                port: basePort + idx,
                listen: '127.0.0.1',
                protocol: 'socks',
                settings: { udp: true }
            })))
        : [];
    if (tunInbounds.length) {
        inbounds.unshift(...tunInbounds);
    }
    const rules = [];
    if (xraySocks) {
        if (enableBalancer) {
            rules.push({ inboundTag: ['socks-in'], balancerTag: 'auto' });
        } else {
            rules.push(...outbounds.map((ob, idx) => ({
                inboundTag: [`socks-in-${idx + 1}`],
                outboundTag: ob.tag || 'proxy'
            })));
        }
    }
    if (tunInbounds.length) {
        if (enableBalancer) {
            rules.unshift({ inboundTag: tunInbounds.map(x => x.tag).filter(Boolean), balancerTag: 'auto' });
        } else {
            const tags = outbounds.map(ob => ob.tag).filter(Boolean);
            for (let i = tunInbounds.length - 1; i >= 0; i--) {
                const obTag = tags[i] || tags[0] || 'proxy';
                rules.unshift({ inboundTag: [tunInbounds[i].tag], outboundTag: obTag });
            }
        }
    }
    if (!rules.length) {
        throw new Error('Xray: at least one inbound (TUN or SOCKS) is required');
    }
    const routing = enableBalancer
        ? {
            rules,
            balancers: [{
                tag: 'auto',
                selector: outbounds.map(ob => ob.tag).filter(Boolean),
                strategy: { type: 'leastPing' }
            }]
        }
        : { rules };
    const config = {
        log: { loglevel: 'warning' },
        inbounds,
        outbounds: [...outbounds, { tag: 'direct', protocol: 'freedom' }, { tag: 'block', protocol: 'blackhole' }],
        routing
    };
    if (enableBalancer) {
        const selector = outbounds.map(ob => ob.tag).filter(Boolean);
        config.observatory = {
            subjectSelector: selector,
            probeURL: probeUrl,
            probeInterval: URLTEST_INTERVAL,
            enableConcurrency: selector.length > 8
        };
    }
    return config;
}

export {
    buildXrayOutbound,
    buildXrayConfig,
};
