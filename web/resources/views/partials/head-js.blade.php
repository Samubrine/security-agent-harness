{{-- Before first paint: html.js says JavaScript runs, so controls that need it (copy and token
     buttons, .needs-js) appear only then. Carries the per-request CSP nonce (SecurityHeaders). --}}
<script nonce="{{ $cspNonce ?? '' }}">document.documentElement.classList.add('js')</script>
