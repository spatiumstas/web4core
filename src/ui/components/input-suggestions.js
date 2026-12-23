let suggestionSequence = 0;

export function createInputSuggestions({ input, menu, choices, label = 'Suggestions' } = {}) {
    if (!input || (!menu && choices === undefined)) return null;
    const doc = input.ownerDocument;
    const view = doc.defaultView;
    const editable = choices !== undefined;
    const originalAttributes = new Map(['role', 'aria-controls', 'aria-haspopup', 'aria-autocomplete', 'aria-expanded', 'aria-activedescendant']
        .map(name => [name, input.getAttribute(name)]));
    let open = false;
    let frame = 0;
    let suppressOpen = false;
    let destroyed = false;
    let activeIndex = -1;
    let renderedValues = [];

    if (!menu) {
        menu = doc.createElement('div');
        menu.className = 'probe-menu probe-menu--compact probe-menu--text-only probe-menu--suggestions';
    }
    if (editable) {
        menu.id ||= `${input.id || `input-${++suggestionSequence}`}-suggestions`;
        menu.setAttribute('role', 'listbox');
        menu.setAttribute('aria-label', label);
        input.setAttribute('role', 'combobox');
        input.setAttribute('aria-haspopup', 'listbox');
        input.setAttribute('aria-autocomplete', 'list');
        input.setAttribute('aria-expanded', 'false');
    }
    doc.body.appendChild(menu);
    menu.hidden = true;
    menu.style.position = 'fixed';
    menu.style.width = 'max-content';
    menu.style.boxSizing = 'border-box';
    menu.style.overflowY = 'auto';
    if (menu.id) input.setAttribute('aria-controls', menu.id);

    const inside = node => !!node && (input.contains(node) || menu.contains(node));
    const buttons = () => Array.from(menu.querySelectorAll('button[data-v]:not(:disabled)'));
    const setStyle = (name, value) => {
        if (menu.style[name] !== value) menu.style[name] = value;
    };
    const usable = () => !destroyed && input.isConnected && menu.isConnected && !input.disabled
        && !input.closest('[inert], [hidden], [aria-hidden="true"]')
        && input.getClientRects().length > 0
        && (!input.checkVisibility || input.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }));

    function setActive(index) {
        activeIndex = index;
        if (!editable) return;
        const items = buttons();
        const selectedValue = input.value.trim().toLowerCase();
        items.forEach((item, itemIndex) => {
            const active = itemIndex === activeIndex;
            const selected = item.dataset.v.toLowerCase() === selectedValue;
            item.classList.toggle('is-active', active);
            item.classList.toggle('is-selected', selected);
            item.setAttribute('aria-selected', String(activeIndex >= 0 ? active : selected));
        });
        const active = items[activeIndex];
        if (active) {
            input.setAttribute('aria-activedescendant', active.id);
            const itemRect = active.getBoundingClientRect();
            const menuRect = menu.getBoundingClientRect();
            if (itemRect.top < menuRect.top) menu.scrollTop -= menuRect.top - itemRect.top;
            else if (itemRect.bottom > menuRect.bottom) menu.scrollTop += itemRect.bottom - menuRect.bottom;
        } else input.removeAttribute('aria-activedescendant');
    }

    function render() {
        if (!editable) return;
        const query = input.value.trim().toLowerCase();
        const available = typeof choices === 'function' ? choices() : choices;
        const values = [...new Set(available || [])].map(String)
            .filter(value => value.toLowerCase().includes(query));
        if (values.length !== renderedValues.length || values.some((value, index) => value !== renderedValues[index])) {
            renderedValues = values;
            activeIndex = -1;
            const items = values.map((value, index) => {
                const item = doc.createElement('button');
                item.type = 'button';
                item.className = 'probe-menu__item';
                item.id = `${menu.id}-${index}`;
                item.dataset.v = value;
                item.tabIndex = -1;
                item.setAttribute('role', 'option');
                const title = doc.createElement('span');
                title.className = 'probe-menu__title';
                title.textContent = value;
                const check = doc.createElement('span');
                check.className = 'probe-menu__check';
                check.setAttribute('aria-hidden', 'true');
                check.textContent = '✓';
                item.append(title, check);
                return item;
            });
            menu.replaceChildren(...items);
        }
        setActive(activeIndex);
    }

    function close() {
        open = false;
        menu.hidden = true;
        if (editable) {
            input.setAttribute('aria-expanded', 'false');
            setActive(-1);
        }
        if (frame) view.cancelAnimationFrame(frame);
        frame = 0;
        doc.removeEventListener('pointerdown', onOutsidePointerDown, true);
        view.removeEventListener('blur', close);
    }

    function position() {
        if (!usable() || menu.hidden) {
            close();
            return false;
        }
        const rect = input.getBoundingClientRect();
        const viewport = view.visualViewport;
        const leftEdge = viewport?.offsetLeft || 0;
        const topEdge = viewport?.offsetTop || 0;
        const width = viewport?.width || view.innerWidth;
        const height = viewport?.height || view.innerHeight;
        const rightEdge = leftEdge + width;
        const bottomEdge = topEdge + height;
        if (!rect.width || !rect.height || rect.bottom <= topEdge || rect.top >= bottomEdge
            || rect.right <= leftEdge || rect.left >= rightEdge) {
            close();
            return false;
        }

        const margin = 8;
        const gap = 6;
        const maxWidth = Math.max(0, Math.floor(width - margin * 2));
        setStyle('maxWidth', `${maxWidth}px`);
        if (editable) setStyle('minWidth', `${Math.min(Math.round(rect.width), maxWidth)}px`);
        const box = menu.getBoundingClientRect();
        const naturalHeight = menu.scrollHeight + box.height - menu.clientHeight;
        const below = bottomEdge - margin - rect.bottom - gap;
        const above = rect.top - gap - topEdge - margin;
        const placeAbove = below < naturalHeight && above > below;
        const available = Math.max(0, placeAbove ? above : below);
        if (available <= 0) {
            close();
            return false;
        }
        setStyle('maxHeight', `${Math.floor(Math.min(available, height - margin * 2, editable ? 260 : Infinity))}px`);
        const placed = menu.getBoundingClientRect();
        const left = Math.max(leftEdge + margin, Math.min(rect.left, rightEdge - margin - placed.width));
        const preferredTop = placeAbove ? rect.top - gap - placed.height : rect.bottom + gap;
        const top = Math.max(topEdge + margin, Math.min(preferredTop, bottomEdge - margin - placed.height));
        setStyle('left', `${Math.round(left)}px`);
        setStyle('top', `${Math.round(top)}px`);
        return true;
    }

    // Layout transitions can move the anchor without a scroll or resize event.
    // Track only while open and write styles only when their values change.
    function track() {
        frame = 0;
        if (open && position()) frame = view.requestAnimationFrame(track);
    }

    function show() {
        if (suppressOpen || !usable()) return;
        render();
        if (!buttons().length) {
            close();
            return;
        }
        if (open) {
            position();
            return;
        }
        open = true;
        menu.style.visibility = 'hidden';
        menu.hidden = false;
        if (!position()) return;
        menu.style.visibility = '';
        if (editable) input.setAttribute('aria-expanded', 'true');
        doc.addEventListener('pointerdown', onOutsidePointerDown, true);
        view.addEventListener('blur', close);
        frame = view.requestAnimationFrame(track);
    }

    function returnFocus() {
        if (!usable()) return;
        suppressOpen = true;
        try { input.focus({ preventScroll: true }); }
        finally { suppressOpen = false; }
    }

    function select(item) {
        if (!item || item.disabled) return;
        suppressOpen = true;
        try {
            close();
            input.value = item.dataset.v;
            input.dispatchEvent(new view.Event('input', { bubbles: true }));
            input.focus({ preventScroll: true });
        } finally { suppressOpen = false; }
    }

    function onOutsidePointerDown(event) {
        if (!inside(event.target)) close();
    }

    function onFocusOut(event) {
        if (inside(event.relatedTarget)) return;
        queueMicrotask(() => {
            if (open && !inside(doc.activeElement)) close();
        });
    }

    function onInput(event) {
        if (!editable || suppressOpen || event.isComposing || doc.activeElement !== input) return;
        activeIndex = -1;
        show();
    }

    function onInputKeyDown(event) {
        if (event.isComposing || event.keyCode === 229) return;
        if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
            show();
            if (!open) return;
            event.preventDefault();
            const items = buttons();
            if (editable) {
                const next = event.key === 'ArrowDown'
                    ? (activeIndex + 1) % items.length
                    : activeIndex < 0 ? items.length - 1 : (activeIndex - 1 + items.length) % items.length;
                setActive(next);
            } else (event.key === 'ArrowDown' ? items[0] : items.at(-1))?.focus();
        } else if (editable && event.key === 'Enter' && open && activeIndex >= 0) {
            event.preventDefault();
            select(buttons()[activeIndex]);
        } else if (event.key === 'Escape') {
            if (open) event.preventDefault();
            close();
        } else if (event.key === 'Tab') close();
    }

    function onMenuKeyDown(event) {
        if (editable || event.isComposing) return;
        const items = buttons();
        const index = items.indexOf(doc.activeElement);
        let next;
        if (event.key === 'ArrowDown') next = index >= 0 ? (index + 1) % items.length : 0;
        if (event.key === 'ArrowUp') next = index >= 0 ? (index - 1 + items.length) % items.length : items.length - 1;
        if (event.key === 'Home') next = 0;
        if (event.key === 'End') next = items.length - 1;
        if (next !== undefined) {
            event.preventDefault();
            items[next]?.focus();
        } else if (event.key === 'Escape') {
            event.preventDefault();
            close();
            returnFocus();
        } else if (event.key === 'Tab') close();
    }

    function onMenuPointerDown(event) {
        if (editable && event.target.closest?.('button[data-v]')) event.preventDefault();
    }

    function onMenuClick(event) {
        const button = event.target.closest?.('button[data-v]');
        if (button && menu.contains(button)) select(button);
    }

    const listeners = [
        [input, 'focus', show],
        [input, 'click', show],
        [input, 'focusout', onFocusOut],
        [input, 'input', onInput],
        [input, 'compositionend', onInput],
        [input, 'keydown', onInputKeyDown],
        [menu, 'focusout', onFocusOut],
        [menu, 'keydown', onMenuKeyDown],
        [menu, 'pointerdown', onMenuPointerDown],
        [menu, 'click', onMenuClick],
    ];
    for (const [target, event, listener] of listeners) target.addEventListener(event, listener);

    return {
        close,
        refresh() {
            if (open) show();
        },
        destroy() {
            close();
            destroyed = true;
            for (const [target, event, listener] of listeners) target.removeEventListener(event, listener);
            for (const [name, value] of originalAttributes) {
                if (value === null) input.removeAttribute(name);
                else input.setAttribute(name, value);
            }
            menu.remove();
        },
    };
}
