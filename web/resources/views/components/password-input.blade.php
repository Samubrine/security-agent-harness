{{-- Password field with a "Lihat" toggle inside the input (design.md §4.11). --}}
@props(['id', 'name', 'autocomplete' => 'current-password', 'placeholder' => 'Password kamu', 'model' => null, 'bag' => 'default'])
<div class="input-wrap" x-data="{ show: false }">
    <input id="{{ $id }}" name="{{ $name }}" :type="show ? 'text' : 'password'" type="password" class="input" required
           autocomplete="{{ $autocomplete }}" placeholder="{{ $placeholder }}" @if ($model) x-model="{{ $model }}" @endif
           @error($name, $bag) aria-invalid="true" aria-describedby="{{ $id }}-error" @enderror {{ $attributes }}>
    <button type="button" class="reveal" @click="show = !show" :aria-pressed="show" aria-controls="{{ $id }}"
            x-text="show ? 'Sembunyikan' : 'Lihat'">Lihat</button>
</div>
