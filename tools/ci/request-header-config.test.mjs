import test from 'node:test';
import assert from 'node:assert/strict';
import { getSubscriptionHeaders } from '../../src/core/subscription.js';
import { buildMihomoSubscriptionConfig } from '../../src/core/mihomo.js';
import { buildMihomoYaml } from '../../src/core/yaml.js';

const urls = ['https://first.example.test/sub', 'https://second.example.test/sub'];

function buildSubscription(headers) {
    const config = buildMihomoSubscriptionConfig(urls, [], { headers, addSocks: true });
    const yaml = buildMihomoYaml(config.proxies, config.groups, config.providers, config.rules, config.listeners, { addSocks: true });
    return { config, yaml };
}

test('removing all headers leaves every provider without a header block or a replacement HWID', () => {
    assert.deepEqual(getSubscriptionHeaders(urls[0], { headers: {} }), {});
    const { config, yaml } = buildSubscription({});
    assert.equal(Object.keys(config.providers).length, urls.length);
    for (const provider of Object.values(config.providers)) {
        assert.equal(Object.hasOwn(provider, 'header'), false);
    }
    assert.doesNotMatch(yaml, /^\s+header:/m);
    assert.doesNotMatch(yaml, /X-HWID/);
});

test('header normalization preserves JavaScript property names as ordinary own data', () => {
    const input = Object.fromEntries([
        ['__proto__', 'prototype-value'],
        ['constructor', 'constructor-value'],
        ['__comments', 'comments-value'],
        [' X-Custom ', '  custom\r\nvalue  '],
        ['X-Empty', '   '],
    ]);
    const headers = getSubscriptionHeaders(urls[0], { headers: input });
    assert.equal(Object.getPrototypeOf(headers), Object.prototype);
    assert.equal(Object.hasOwn(headers, '__proto__'), true);
    assert.equal(headers.__proto__, 'prototype-value');
    assert.equal(headers.constructor, 'constructor-value');
    assert.equal(headers.__comments, 'comments-value');
    assert.equal(headers['X-Custom'], 'custom value');
    assert.equal(Object.hasOwn(headers, 'X-Empty'), false);

    const { config } = buildSubscription(headers);
    const expected = Object.fromEntries(Object.entries(headers).map(([name, value]) => [name, [value]]));
    for (const provider of Object.values(config.providers)) {
        assert.deepEqual(provider.header, expected);
    }
});

test('provider headers keep YAML indicators, reserved-looking keys and scalar-looking values literal', () => {
    const headers = Object.fromEntries([
        ['#Header', '#literal'],
        ['!Header', '001'],
        ['*Header', 'true'],
        ['null', 'null'],
        ['123', '2027-01-02'],
        ['__proto__', 'prototype-value'],
        ['constructor', 'constructor-value'],
        ['__comments', 'comments-value'],
        ['X-Escaped', 'quote " and \\ backslash\tvalue'],
    ]);
    const { yaml } = buildSubscription(headers);
    const expectedHeaderBlock = [
        '    header:',
        '      "123":',
        '        - "2027-01-02"',
        '      "#Header":',
        '        - "#literal"',
        '      "!Header":',
        '        - "001"',
        '      "*Header":',
        '        - "true"',
        '      "null":',
        '        - "null"',
        '      __proto__:',
        '        - "prototype-value"',
        '      constructor:',
        '        - "constructor-value"',
        '      __comments:',
        '        - "comments-value"',
        '      X-Escaped:',
        '        - "quote \\" and \\\\ backslash\\tvalue"',
    ].join('\n');
    assert.equal(yaml.split(expectedHeaderBlock).length - 1, urls.length);
    assert.equal((yaml.match(/^    # Subscription refresh interval$/gm) || []).length, urls.length);
    assert.equal((yaml.match(/^      # Health-check interval$/gm) || []).length, urls.length);
});

test('ordinary non-header objects retain their existing metadata comment handling', () => {
    const yaml = buildMihomoYaml([
        { name: 'sample', type: 'socks5', server: 'example.test', port: 1080, __comments: { port: 'Proxy port' } },
    ], [], {}, [], [], { addSocks: true });
    assert.match(yaml, /port: 1080\n\s+# Proxy port/);
    assert.doesNotMatch(yaml, /__comments:/);
});
