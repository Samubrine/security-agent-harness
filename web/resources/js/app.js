import Alpine from 'alpinejs';
import agentChat from './agent-chat';
import approveAction from './approve-action';
import logConnect from './log-connect';
import verifyServer from './verify-server';

window.Alpine = Alpine;
Alpine.data('agentChat', agentChat);
Alpine.data('approveAction', approveAction);
Alpine.data('logConnect', logConnect);
Alpine.data('verifyServer', verifyServer);
// Chat list beside the chat: remembered open/closed on wide screens; on phones it starts closed
// and slides in over the chat. The layout's head script applies the same choice before first
// paint (html.chat-list-closed), and transitions only switch on once Alpine has taken over
// (is-ready), so a page load never animates.
Alpine.data('chatShell', () => ({
    open: false,
    ready: false,
    wide() { return window.matchMedia('(min-width: 900px)').matches; },
    init() {
        this.open = !document.documentElement.classList.contains('chat-list-closed');
        requestAnimationFrame(() => requestAnimationFrame(() => { this.ready = true; }));
    },
    toggle() {
        this.open = !this.open;
        document.documentElement.classList.toggle('chat-list-closed', !this.open);
        if (this.wide()) { try { localStorage.setItem('aegis-chat-list', this.open ? 'open' : 'closed'); } catch {} }
    },
}));
Alpine.start();

const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

/* -------------------------------------------------------- live announcer */
let live;
function announce(message) {
    if (!live) {
        live = document.createElement('div');
        live.className = 'sr-only';
        live.setAttribute('role', 'status');
        live.setAttribute('aria-live', 'polite');
        document.body.appendChild(live);
    }
    live.textContent = '';
    requestAnimationFrame(() => { live.textContent = message; });
}

/* ---------------------------------------------------------------- toasts */
const icons = { ok: 'i-check', bad: 'i-warn' };
function dismiss(toast) {
    if (!toast || toast.classList.contains('leaving')) return;
    toast.classList.add('leaving');
    setTimeout(() => toast.remove(), reduced ? 0 : 220);
}
function toast(message, kind = 'ok', { action, timeout = kind === 'ok' ? 5000 : 0 } = {}) {
    const host = document.getElementById('toasts');
    if (!host) return;
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.setAttribute('role', kind === 'bad' ? 'alert' : 'status');
    el.innerHTML = `<svg class="icon" aria-hidden="true"><use href="#${icons[kind] || icons.ok}"/></svg><span></span>`;
    el.querySelector('span').textContent = message;
    if (action) {
        const a = document.createElement('button');
        a.type = 'button'; a.className = 'text-button'; a.textContent = action.label;
        a.addEventListener('click', () => { dismiss(el); action.run(); });
        el.append(a);
    }
    el.insertAdjacentHTML('beforeend', '<button type="button" class="toast-close" aria-label="Dismiss"><svg class="icon" aria-hidden="true"><use href="#i-close"/></svg></button>');
    host.appendChild(el);
    if (timeout) setTimeout(() => dismiss(el), timeout);
}
document.addEventListener('click', (e) => {
    const close = e.target.closest('.toast-close');
    if (close) dismiss(close.closest('.toast'));
});
document.querySelectorAll('.toast[data-autodismiss]').forEach((t) => setTimeout(() => dismiss(t), Number(t.dataset.autodismiss)));

/* Shared helpers for page scripts. */
window.aegis = {
    toast,
    announce,
    agent(state) {
        document.documentElement.dataset.agent = state;
        const label = document.getElementById('agent-status');
        if (label) label.textContent = state === 'busy' ? 'Asisten bekerja' : 'Asisten siap';
    },
    pending(button, on, text) {
        if (!button) return;
        button.classList.toggle('is-loading', on);
        button.toggleAttribute('aria-busy', on);
        if (on) { button.dataset.wasDisabled = button.disabled ? '1' : ''; button.setAttribute('aria-disabled', 'true'); }
        else { button.removeAttribute('aria-disabled'); }
        if (on && text) announce(text);
    },
    async flash(button, ok, label) {
        if (!button) return;
        button.classList.add(ok ? 'is-success' : 'is-error');
        const prev = button.dataset.label ?? button.textContent;
        if (label) { button.dataset.label = prev; button.textContent = label; }
        await new Promise((r) => setTimeout(r, ok ? 700 : 900));
        button.classList.remove('is-success', 'is-error');
        if (label) button.textContent = prev;
    },
};

/* ------------------------------------------------------------ forms: pending */
// A form with data-pending disables its submit button while the request runs, so a second click
// cannot send it twice. Entered values are never cleared.
document.addEventListener('submit', (e) => {
    const form = e.target;
    if (!form.matches('form[data-pending]') || e.defaultPrevented) return;
    const button = e.submitter || form.querySelector('[type=submit]');
    if (form.dataset.sent) { e.preventDefault(); return; }
    form.dataset.sent = '1';
    window.aegis.pending(button, true, form.dataset.pending || 'Sebentar…');
    // If the page is restored from the back/forward cache, make the form usable again.
});
window.addEventListener('pageshow', () => {
    document.querySelectorAll('form[data-sent]').forEach((f) => {
        delete f.dataset.sent;
        window.aegis.pending(f.querySelector('.is-loading'), false);
    });
});

/* ------------------------------------------------------------- count up */
// Whole numbers marked data-count roll up from 0 once their card has risen in (the card's
// place in the entrance sequence comes from the CSS --base delay). The final number is in the
// HTML, so without JS, or with reduced motion, nothing changes.
if (!reduced) {
    const format = new Intl.NumberFormat('id-ID');
    const ms = (v) => (v.trim().endsWith('ms') ? parseFloat(v) : parseFloat(v) * 1000) || 0;
    document.querySelectorAll('[data-count]').forEach((el) => {
        const target = Number(el.dataset.count);
        if (!Number.isFinite(target) || target <= 0) return;
        el.textContent = '0';
        const style = getComputedStyle(el);
        const step = ms(style.getPropertyValue('--step')) || 70;
        const order = (parseFloat(style.getPropertyValue('--d')) || 0) + (parseFloat(style.getPropertyValue('--k')) || 0);
        const wait = order * step + 200;
        const duration = 900;
        setTimeout(() => {
            // Progress is read from performance.now() (a frame's own timestamp can be earlier,
            // which once gave "-46"), and a final timer sets the exact number in case frames
            // stop, e.g. in a background tab.
            const start = performance.now();
            const done = () => { el.textContent = format.format(target); };
            const tick = () => {
                const t = Math.min(1, Math.max(0, (performance.now() - start) / duration));
                el.textContent = format.format(Math.round(target * (1 - (1 - t) ** 3)));
                if (t < 1) requestAnimationFrame(tick);
            };
            requestAnimationFrame(tick);
            setTimeout(done, duration + 50);
        }, wait);
    });
}

/* ---------------------------------------------------------- scroll reveal */
// A few below-the-fold groups fade in once as they enter the viewport. Without JS or
// IntersectionObserver the groups simply stay visible.
const reveals = document.querySelectorAll('[data-reveal]');
if ('IntersectionObserver' in window && !reduced && reveals.length) {
    const io = new IntersectionObserver((entries) => {
        entries.forEach((en) => { if (en.isIntersecting) { en.target.classList.add('is-in'); io.unobserve(en.target); } });
    }, { rootMargin: '0px 0px -8% 0px' });
    reveals.forEach((el) => io.observe(el));
} else {
    reveals.forEach((el) => el.classList.add('is-in'));
}

/* ------------------------------------------------------------- dialogs */
// Inline handlers are blocked by the Content-Security-Policy, so dialogs are wired here:
// data-dialog-open="id" opens one, data-dialog-close closes its own, data-backdrop-close closes
// on a click outside the box, and dialog[data-open] opens on load (e.g. after a failed submit).
document.addEventListener('click', (e) => {
    const opener = e.target.closest('[data-dialog-open]');
    if (opener) { document.getElementById(opener.dataset.dialogOpen)?.showModal(); return; }
    const closer = e.target.closest('[data-dialog-close]');
    if (closer) { closer.closest('dialog')?.close(); return; }
    if (e.target.matches('dialog[data-backdrop-close]')) e.target.close();
});
document.querySelectorAll('dialog[data-open]').forEach((d) => d.showModal());

/* Anchor buttons that should also move keyboard focus to a field (e.g. "Start a conversation"). */
document.addEventListener('click', (e) => {
    const a = e.target.closest('a[data-focus]');
    if (!a) return;
    const target = document.querySelector(a.dataset.focus);
    if (!target) return;
    e.preventDefault();
    target.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'center' });
    setTimeout(() => target.focus({ preventScroll: true }), reduced ? 0 : 300);
});
