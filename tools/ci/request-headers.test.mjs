import test from 'node:test';
import assert from 'node:assert/strict';
import { RequestHeadersError, validateRequestHeaderRows } from '../../src/ui/components/request-headers.js';

test('empty and unfinished optional rows do not introduce headers', () => {
    const result = validateRequestHeaderRows([
        { name: '', value: '' },
        { name: 'User-Agent', value: '  ' },
        { name: 'unfinished name', value: '' },
    ]);
    assert.deepEqual(result, { headers: {}, errors: [], count: 0 });

    const rows = [{ name: 'X-HWID', value: 'example-device-id' }];
    assert.equal(validateRequestHeaderRows(rows).count, 1);
    rows.splice(0, 1);
    assert.deepEqual(validateRequestHeaderRows(rows).headers, {});
});

test('complete pairs are trimmed while Unicode values and internal tabs are preserved', () => {
    const rows = [
        { name: ' User-Agent ', value: ' client/1.0 ' },
        { name: 'X-Device-Model', value: ' Устройство № 1 ' },
        { name: 'X-Example', value: 'one\ttwo' },
    ];
    const before = structuredClone(rows);
    const result = validateRequestHeaderRows(rows);
    assert.deepEqual(result.headers, {
        'User-Agent': 'client/1.0',
        'X-Device-Model': 'Устройство № 1',
        'X-Example': 'one\ttwo',
    });
    assert.equal(result.count, 3);
    assert.deepEqual(result.errors, []);
    assert.deepEqual(rows, before);
});

test('a value without a name identifies the name field instead of being dropped', () => {
    const result = validateRequestHeaderRows([{ name: ' ', value: 'provided' }]);
    assert.deepEqual(result.headers, {});
    assert.equal(result.errors.length, 1);
    assert.equal(result.errors[0].index, 0);
    assert.equal(result.errors[0].field, 'name');
});

test('header names accept HTTP token symbols and keep special object keys as own properties', () => {
    const names = ['#Example', '!Example', "!#$%&'*+.^_`|~-", '123', '__proto__', 'constructor', '__comments'];
    const result = validateRequestHeaderRows(names.map(name => ({ name, value: 'provided' })));
    assert.deepEqual(result.errors, []);
    assert.equal(result.count, names.length);
    assert.equal(Object.getPrototypeOf(result.headers), Object.prototype);
    for (const name of names) {
        assert.equal(Object.hasOwn(result.headers, name), true);
        assert.equal(result.headers[name], 'provided');
    }
});

test('header names reject spaces, separators, non-ASCII names, and embedded controls', () => {
    const names = ['Bad Name', 'X:Name', 'X/Name', 'X(Name)', 'Заголовок', '\nX-Name', 'X-Name\r'];
    for (const name of names) {
        const result = validateRequestHeaderRows([{ name, value: 'provided' }]);
        assert.deepEqual(result.headers, {}, name);
        assert.equal(result.errors.length, 1, name);
        assert.equal(result.errors[0].field, 'name', name);
    }
});

test('line breaks and control characters are rejected before value trimming', () => {
    for (const control of ['\u0000', '\u0007', '\n', '\r', '\u001f', '\u007f']) {
        for (const value of [control, `value${control}`, `${control}value`, `a${control}b`]) {
            const result = validateRequestHeaderRows([{ name: 'X-Example', value }]);
            assert.deepEqual(result.headers, {});
            assert.equal(result.errors.length, 1);
            assert.equal(result.errors[0].field, 'value');
        }
    }
});

test('active duplicate names are reported on both rows without silently overwriting values', () => {
    const result = validateRequestHeaderRows([
        { name: 'X-Device-OS', value: 'OpenWRT' },
        { name: ' x-device-os ', value: 'KeeneticOS' },
        { name: 'X-HWID', value: 'example-device-id' },
    ]);
    assert.deepEqual(result.headers, { 'X-HWID': 'example-device-id' });
    assert.deepEqual(result.errors.map(({ index, field }) => ({ index, field })), [
        { index: 0, field: 'name' },
        { index: 1, field: 'name' },
    ]);

    const optionalDuplicate = validateRequestHeaderRows([
        { name: 'User-Agent', value: '' },
        { name: 'user-agent', value: 'client/1.0' },
    ]);
    assert.deepEqual(optionalDuplicate.errors, []);
    assert.deepEqual(optionalDuplicate.headers, { 'user-agent': 'client/1.0' });
});

test('editor errors identify request headers and retain the invalid field information', () => {
    const { errors } = validateRequestHeaderRows([{ name: '', value: 'provided' }]);
    const error = new RequestHeadersError(errors);
    assert.equal(error.name, 'RequestHeadersError');
    assert.match(error.message, /^Request headers: /);
    assert.equal(error.errors, errors);
});
