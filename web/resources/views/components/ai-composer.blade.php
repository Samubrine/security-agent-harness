{{-- Tanya AI (design.md §4.8): a question about what is on this page. It is POSTed to chat.ask,
     which opens a new chat with the question and $context already filled in and sends it there, so the answer streams in the
     agent chat instead of holding this page while the agent works. --}}
@props(['context', 'chips' => [], 'placeholder' => 'Tanya AI soal kejadian ini…'])
<form class="ai-compose" method="POST" action="{{ route('chat.ask') }}" x-data="{ q: '' }"
      @submit="if (q.trim().length < 2) { $event.preventDefault(); $refs.q.focus() }">
    @csrf
    <input type="hidden" name="konteks" value="{{ $context }}">
    <input type="hidden" name="mode" value="guided_secops_copilot">
    <label class="sr-only" for="ai-compose-q">Pertanyaan untuk AI</label>
    <textarea id="ai-compose-q" name="tanya" x-ref="q" x-model="q" rows="1" maxlength="3000" placeholder="{{ $placeholder }}"
              @keydown.enter="if (!$event.shiftKey && !$event.isComposing) { $event.preventDefault(); $el.form.requestSubmit() }"></textarea>
    <div class="ai-compose-foot">
        <div class="chips" aria-label="Pertanyaan cepat">
            @foreach ($chips as $chip)
                <button type="button" class="chip" @click="q = @js($chip); $refs.q.focus()">{{ $chip }}</button>
            @endforeach
        </div>
        <button type="submit" class="btn btn-primary"><svg class="ico" aria-hidden="true"><use href="#i-up"/></svg>Tanya</button>
    </div>
</form>
