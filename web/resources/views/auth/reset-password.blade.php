<x-auth-layout title="Password baru">
    <h1>Password baru</h1>
    <p class="sub">Pakai password yang belum pernah kamu pakai di tempat lain.</p>

    <form method="POST" action="{{ route('password.store') }}">
        @csrf
        <input type="hidden" name="token" value="{{ $request->route('token') }}">
        <div class="field">
            <label class="label" for="email">Email</label>
            <input id="email" class="input" type="email" name="email" value="{{ old('email', $request->email) }}" required autocomplete="username"
                   @error('email') aria-invalid="true" aria-describedby="email-error" @enderror>
            <x-field-error name="email" />
        </div>
        <div class="field">
            <label class="label" for="password">Password baru</label>
            <x-password-input id="password" name="password" autocomplete="new-password" placeholder="Minimal 15 karakter" autofocus />
            <p class="muted" style="margin:0;font-size:13px">Minimal 15 karakter. Boleh berupa kalimat; password yang pernah bocor ditolak.</p>
            <x-field-error name="password" />
        </div>
        <div class="field" style="margin-bottom:28px">
            <label class="label" for="password_confirmation">Ulangi password baru</label>
            <x-password-input id="password_confirmation" name="password_confirmation" autocomplete="new-password" placeholder="Tulis sekali lagi" />
            <x-field-error name="password_confirmation" />
        </div>
        <button type="submit" class="btn btn-primary btn-block">Simpan password</button>
    </form>
</x-auth-layout>
