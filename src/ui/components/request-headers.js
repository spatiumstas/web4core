import { createInputSuggestions } from './input-suggestions.js';

const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const HEADER_CONTROL = /[\u0000-\u0008\u000a-\u001f\u007f]/;
const HEADER_SUGGESTIONS = ['User-Agent', 'X-Device-Model', 'X-Device-OS', 'X-HWID', 'X-Ver-OS'];
const DEVICE_OS_SUGGESTIONS = ['KeeneticOS', 'OpenWRT'];
let editorSequence = 0;

export class RequestHeadersError extends Error {
    constructor(errors = []) {
        super('Request headers: ' + (errors[0]?.message || 'Check the highlighted fields.'));
        this.name = 'RequestHeadersError';
        this.errors = errors;
    }
}

export function validateRequestHeaderRows(rows) {
    const errors = [];
    const entries = [];
    const names = new Map();

    rows.forEach((row, index) => {
        const rawName = String(row?.name ?? '');
        const rawValue = String(row?.value ?? '');
        const name = rawName.trim();
        const value = rawValue.trim();
        const invalidValue = HEADER_CONTROL.test(rawValue);

        // Empty values are optional, including the initial User-Agent row.
        if (!value && !invalidValue) return;

        if (!name) {
            errors.push({ index, field: 'name', message: 'Enter a header name for this value.' });
        } else if (!HEADER_NAME.test(name) || HEADER_CONTROL.test(rawName)) {
            errors.push({ index, field: 'name', message: 'Use an HTTP header name without spaces or separators such as a colon.' });
        } else {
            const normalized = name.toLowerCase();
            if (!names.has(normalized)) names.set(normalized, []);
            names.get(normalized).push({ index, name });
        }

        if (invalidValue) {
            errors.push({ index, field: 'value', message: 'Remove line breaks and control characters from the header value.' });
        }
        entries.push({ index, name, value });
    });

    for (const group of names.values()) {
        if (group.length < 2) continue;
        for (const { index, name } of group) {
            errors.push({ index, field: 'name', message: `Header "${name}" is already added. Names are case-insensitive.` });
        }
    }

    errors.sort((a, b) => a.index - b.index || Number(a.field === 'value') - Number(b.field === 'value'));
    const invalidRows = new Set(errors.map(error => error.index));
    const headers = Object.fromEntries(entries
        .filter(entry => !invalidRows.has(entry.index))
        .map(({ name, value }) => [name, value]));
    return { headers, errors, count: Object.keys(headers).length };
}

export function createRequestHeadersEditor({ field, initialHeaders = [], onChange } = {}) {
    const list = field?.querySelector('[data-header-list]');
    const add = field?.querySelector('[data-header-add]');
    const empty = field?.querySelector('[data-header-empty]');
    const columns = field?.querySelector('[data-header-columns]');
    const template = field?.querySelector('template[data-header-template]');
    if (!list || !add || !template?.content.firstElementChild) return null;

    const prefix = `request-headers-${++editorSequence}`;
    const suggestions = new Map();
    let rowSequence = 0;
    const getRows = () => Array.from(list.querySelectorAll('.headers-disclosure__row'));
    const closeSuggestions = () => {
        for (const pickers of suggestions.values()) pickers.forEach(picker => picker.close());
    };

    const update = () => {
        const rows = getRows();
        const result = validateRequestHeaderRows(rows.map(row => ({
            name: row.querySelector('[data-header-name]').value,
            value: row.querySelector('[data-header-value]').value,
        })));
        if (empty) empty.hidden = rows.length > 0;
        if (columns) columns.hidden = rows.length === 0;

        rows.forEach((row, index) => {
            const nameInput = row.querySelector('[data-header-name]');
            const valueInput = row.querySelector('[data-header-value]');
            const remove = row.querySelector('[data-header-remove]');
            const errorText = row.querySelector('[data-header-error]');
            const name = nameInput.value.trim();
            const rowErrors = result.errors.filter(error => error.index === index);

            nameInput.setAttribute('aria-label', `Header name ${index + 1}`);
            valueInput.setAttribute('aria-label', name ? `${name} value` : `Header value ${index + 1}`);
            remove.setAttribute('aria-label', name ? `Remove ${name}` : `Remove header ${index + 1}`);
            suggestions.get(row)?.[1].refresh();

            for (const [input, fieldName] of [[nameInput, 'name'], [valueInput, 'value']]) {
                const message = rowErrors.filter(error => error.field === fieldName).map(error => error.message).join(' ');
                input.classList.toggle('input-error', !!message);
                input.setAttribute('aria-invalid', String(!!message));
                input.setCustomValidity(message);
            }
            if (errorText) {
                errorText.textContent = rowErrors.map(error => error.message).join(' ');
                errorText.hidden = rowErrors.length === 0;
            }
        });
        return result;
    };

    const appendRow = ({ name = '', value = '' } = {}) => {
        const row = template.content.firstElementChild.cloneNode(true);
        const rowId = `${prefix}-${++rowSequence}`;
        const nameInput = row.querySelector('[data-header-name]');
        const valueInput = row.querySelector('[data-header-value]');
        const errorText = row.querySelector('[data-header-error]');
        nameInput.id = `${rowId}-name`;
        valueInput.id = `${rowId}-value`;
        nameInput.value = name;
        valueInput.value = value;
        if (errorText) {
            errorText.id = `${rowId}-error`;
            nameInput.setAttribute('aria-describedby', errorText.id);
            valueInput.setAttribute('aria-describedby', errorText.id);
        }
        list.appendChild(row);
        suggestions.set(row, [
            createInputSuggestions({ input: nameInput, choices: HEADER_SUGGESTIONS, label: 'Header names' }),
            createInputSuggestions({
                input: valueInput,
                choices: () => nameInput.value.trim().toLowerCase() === 'x-device-os' ? DEVICE_OS_SUGGESTIONS : [],
                label: 'Device operating systems',
            }),
        ]);
        return row;
    };

    const changed = () => {
        update();
        onChange?.();
    };

    list.addEventListener('input', event => {
        if (event.target.matches('[data-header-name], [data-header-value]')) changed();
    });
    list.addEventListener('click', event => {
        const remove = event.target.closest?.('[data-header-remove]');
        if (!remove) return;
        const row = remove.closest('.headers-disclosure__row');
        if (!row || !list.contains(row)) return;
        const rows = getRows();
        const index = rows.indexOf(row);
        const next = rows[index + 1] || rows[index - 1];
        suggestions.get(row)?.forEach(picker => picker.destroy());
        suggestions.delete(row);
        row.remove();
        changed();
        if (next) next.querySelector('[data-header-name]').focus();
        else add.focus();
    });
    add.addEventListener('click', event => {
        // The action lives inside summary, whose default click toggles details.
        event.preventDefault();
        event.stopPropagation();
        field.open = true;
        const row = appendRow();
        changed();
        const input = row.querySelector('[data-header-name]');
        const rect = input.getBoundingClientRect();
        if (rect.top < 12 || rect.bottom > window.innerHeight - 12) {
            input.scrollIntoView({ block: 'nearest', inline: 'nearest' });
        }
        input.focus({ preventScroll: true });
    });
    field.addEventListener('toggle', () => {
        if (!field.open) closeSuggestions();
    });

    initialHeaders.forEach(appendRow);
    update();

    return {
        closeSuggestions,
        getHeaders() {
            const result = update();
            if (result.errors.length) throw new RequestHeadersError(result.errors);
            return result.headers;
        },
        focusInvalid() {
            const result = update();
            const first = result.errors[0];
            if (!first) return false;
            field.open = true;
            getRows()[first.index]?.querySelector(`[data-header-${first.field}]`)?.focus();
            return true;
        },
    };
}
