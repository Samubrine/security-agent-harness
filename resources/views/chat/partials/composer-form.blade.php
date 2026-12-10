{{-- Message box. $action: where it posts. $withMode: show the mode picker (new chats only). --}}
@error('content')<p class="field-error" role="alert">{{ $message }}</p>@enderror
<form method="POST" action="{{ $action }}" @submit.prevent="run($el)" novalidate>
    @csrf
    <label class="sr-only" for="messageInput">Message</label>
    <div class="compose-box" :class="{ invalid }">
        <textarea id="messageInput" x-ref="input" name="content" rows="1" required maxlength="4000" :readonly="busy"
            :aria-invalid="invalid" aria-describedby="composer-help" @if($withMode) autofocus @endif
            placeholder="Ask about your lab…"
            @input="invalid = false; $el.style.height = '40px'; $el.style.height = Math.min($el.scrollHeight, 180) + 'px'"
            @keydown.enter="if (!$event.shiftKey && !$event.isComposing) { $event.preventDefault(); run($el.form) }">{{ old('content') }}</textarea>
        <button type="submit" class="button primary" :class="{ 'is-loading': busy, 'is-success': sent }" :disabled="busy"><span>Send</span></button>
    </div>
    <p class="field-error" role="alert" x-show="invalid" x-cloak>Write a question first, at least two characters.</p>
    <div class="compose-foot">
        @if ($withMode)
            {{-- Mode: a pill that opens a short menu. The choices are real radios, so arrows, Enter and Esc work. --}}
            <div class="mode-menu" x-data="{ menu: false, up: false, place: {}, mode: @js(old('agent_mode', 'autonomous_investigation')), labels: @js(collect(\App\Models\ChatSession::MODES)->map(fn ($m) => $m[0])) }"
                 @click.outside="menu = false" @resize.window="menu = false" @keydown.escape.stop="if (menu) { menu = false; $refs.modeBtn.focus() }">
                <button type="button" class="mode-btn" x-ref="modeBtn" @click="if (menu) { menu = false; return }
                    {{-- Placed against the window so no scrolling area can clip it: below if it fits, otherwise on the roomier side. --}}
                    const r = $el.getBoundingClientRect(), below = window.innerHeight - r.bottom - 16, above = r.top - 16;
                    up = below < 380 && above > below;
                    place = { left: r.left + 'px', maxHeight: (up ? above : below) + 'px', top: up ? 'auto' : (r.bottom + 8) + 'px', bottom: up ? (window.innerHeight - r.top + 8) + 'px' : 'auto' };
                    menu = true" :aria-expanded="menu" aria-controls="mode-panel" aria-label="Agent mode">
                    <svg class="icon" aria-hidden="true"><use href="#i-shield"/></svg>
                    <span x-text="labels[mode]">{{ \App\Models\ChatSession::MODES[old('agent_mode', 'autonomous_investigation')][0] ?? '' }}</span>
                    <svg class="icon icon-chevron" :class="{ 'is-open': menu }" aria-hidden="true"><use href="#i-chevron"/></svg>
                </button>
                <fieldset class="mode-panel" :class="{ up }" :style="place" id="mode-panel" x-show="menu" x-cloak
                          x-transition:enter="menu-enter" x-transition:enter-start="menu-from" x-transition:enter-end="menu-to"
                          x-transition:leave="menu-leave" x-transition:leave-start="menu-to" x-transition:leave-end="menu-from">
                    <legend class="mode-legend">How the agent should work</legend>
                    @foreach (\App\Models\ChatSession::MODES as $value => [$label, $hint])
                        <label class="mode-option">
                            <input type="radio" name="agent_mode" value="{{ $value }}" x-model="mode"
                                   @click="if ($event.detail) menu = false" @keydown.enter.prevent="menu = false; $refs.modeBtn.focus()">
                            <svg class="icon mode-check" aria-hidden="true"><use href="#i-check"/></svg>
                            <span><strong>{{ $label }}</strong><small>{{ $hint }}</small></span>
                        </label>
                    @endforeach
                </fieldset>
            </div>
        @endif
        <p class="hint" id="composer-help">Enter sends · Shift+Enter adds a line · Checks only run against the signed lab scope.</p>
    </div>
</form>
