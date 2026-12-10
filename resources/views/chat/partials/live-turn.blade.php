{{-- The turn in progress: the question just sent, then the agent's live steps as its answer. --}}
<div class="msg-user" x-show="pending" x-cloak>
    <div class="msg-meta">{{ preg_replace('/\s*\(.*\)/', '', auth()->user()->name) }} · now</div>
    <div class="msg-text" x-text="pending"></div>
</div>
<article class="msg-agent msg-working" x-ref="live" x-show="busy || error" x-cloak aria-label="Agent progress">
    <div class="msg-meta">
        <strong>AEGIS</strong>
        <span class="live-chip" x-show="busy"><i aria-hidden="true"></i>Working</span>
        <span class="working" x-show="busy" x-text="status">The agent is working.</span>
    </div>
    <ol class="live-steps" aria-live="polite" aria-label="Agent progress">
        <template x-for="(s, i) in steps" :key="i">
            <li class="live-step" :class="[s.kind, s.state]">
                <span class="live-dot" aria-hidden="true"></span>
                <span class="live-label" x-text="s.label + (s.count > 1 ? ' (×' + s.count + ')' : '')"></span>
                <span class="live-result" x-show="s.result" x-text="s.result"></span>
            </li>
        </template>
    </ol>
    <p class="field-error" role="alert" x-show="error"><span x-text="error"></span> <button type="button" class="button small" @click="retry()">Try again</button></p>
</article>
