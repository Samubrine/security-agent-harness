@props(['name', 'id' => null, 'bag' => 'default'])
@error($name, $bag)<p class="error" id="{{ $id ?? $name }}-error">{{ $message }}</p>@enderror
