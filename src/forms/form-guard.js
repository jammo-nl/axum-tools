// form-guard widget. Usage:
//   <script src="/forms/widget.js"></script>
//   <form data-guard="contact" action="/contact"> ... <input name="_gotcha" hidden tabindex="-1" autocomplete="off">
// The challenge URL is derived from the script URL; override it with data-guard-challenge="..." on the form.
// With data-guard-submit the form is then submitted the ordinary way (no JSON), with the proof in the hidden field "_guard".
// Events on the form: "guard:success" (not with data-guard-submit) and "guard:error" (detail: { status, error, response }).
// Requires a secure context (https or localhost) because of crypto.subtle.
(() => {
    const scriptSrc = document.currentScript && document.currentScript.src;
    const MIN_WAIT_MARGIN_MS = 1000; // the server counts in whole seconds
    const states = new WeakMap();
    const busy = new Map(); // form -> its button

    function challengeUrl(form) {
        if (form.dataset.guardChallenge) return form.dataset.guardChallenge;
        return new URL(`challenge/${encodeURIComponent(form.dataset.guard)}`, scriptSrc).href;
    }

    function leadingZeroBits(bytes) {
        let n = 0;
        for (const b of bytes) {
            if (b === 0) { n += 8; continue; }
            return n + Math.clz32(b) - 24;
        }
        return n;
    }

    // Hash in blocks: much faster than one await per attempt.
    async function solve({ salt, difficulty }) {
        const encoder = new TextEncoder();
        for (let start = 0; ; start += 256) {
            const hashes = await Promise.all(Array.from({ length: 256 }, (_, i) =>
                crypto.subtle.digest("SHA-256", encoder.encode(`${salt}${start + i}`))));
            const hit = hashes.findIndex(h => leadingZeroBits(new Uint8Array(h)) >= difficulty);
            if (hit >= 0) return start + hit;
        }
    }

    async function prepare(form) {
        const res = await fetch(challengeUrl(form), { cache: "no-store" });
        if (!res.ok) throw Object.assign(new Error("challenge failed"), { status: res.status });
        const challenge = await res.json();
        const receivedAt = Date.now();
        return { receivedAt, proof: { ...challenge, nonce: await solve(challenge) } };
    }

    function start(form) {
        const promise = prepare(form);
        promise.catch(() => states.delete(form)); // retried on submit
        states.set(form, promise);
        return promise;
    }

    const guarded = e => e.target && e.target.closest && e.target.closest("form[data-guard]");

    document.addEventListener("focusin", e => {
        const form = guarded(e);
        if (form && !states.has(form)) start(form);
    });
    // A field with autofocus already has the focus.
    const focused = document.activeElement && document.activeElement.closest("form[data-guard]");
    if (focused) start(focused);

    function release(form) {
        const button = busy.get(form);
        if (button) button.disabled = false;
        busy.delete(form);
    }
    // Back on the page with "previous": the form can be submitted again.
    addEventListener("pageshow", e => { if (e.persisted) [...busy.keys()].forEach(release); });

    function withProof(form, proof) {
        let field = form.querySelector('input[name="_guard"]');
        if (!field) {
            field = document.createElement("input");
            field.type = "hidden";
            field.name = "_guard";
            form.append(field);
        }
        field.value = JSON.stringify(proof);
    }

    document.addEventListener("submit", async e => {
        const form = guarded(e);
        if (!form) return;
        e.preventDefault();
        if (busy.has(form)) return;
        const button = e.submitter || form.querySelector('[type="submit"], button:not([type])');
        busy.set(form, button);
        if (button) button.disabled = true;
        let leaving = false;

        const emit = (name, detail) => form.dispatchEvent(new CustomEvent(name, { detail, bubbles: true }));
        try {
            const fields = {};
            let honeypot = "";
            for (const [key, value] of new FormData(form)) {
                if (typeof value !== "string") continue; // files are not supported
                if (key === "_gotcha") honeypot = value;
                else if (key.endsWith("[]")) (fields[key.slice(0, -2)] ||= []).push(value);
                else fields[key] = value;
            }

            let state = await (states.get(form) || start(form));
            // Too old (form open for a long time): fetch a new challenge.
            if (Date.now() - state.receivedAt > 15 * 60 * 1000) state = await start(form);
            const minWait = Number(form.dataset.guardMinMs || 2000) + MIN_WAIT_MARGIN_MS;
            const wait = minWait - (Date.now() - state.receivedAt);
            if (wait > 0) await new Promise(r => setTimeout(r, wait));
            states.delete(form); // a challenge can be used once

            if ("guardSubmit" in form.dataset) {
                withProof(form, state.proof);
                leaving = true; // the button stays off until the next page is there
                HTMLFormElement.prototype.submit.call(form);
                return;
            }

            const response = await fetch(form.getAttribute("action") || location.href, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ fields, honeypot, proof: state.proof }),
            });
            if (response.ok) {
                form.reset();
                emit("guard:success", { status: response.status, response });
            } else {
                const body = await response.json().catch(() => ({}));
                emit("guard:error", { status: response.status, error: body.error, response });
            }
        } catch (error) {
            states.delete(form);
            emit("guard:error", { status: error.status || 0, error: "network", response: null });
        } finally {
            if (!leaving) release(form);
        }
    });
})();
