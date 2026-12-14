<x-auth-layout title="Masuk">
    <h1>Masuk</h1>
    <p class="sub">Lanjutkan menjaga servermu.</p>

    @if (session('status'))<p class="notice" role="status">{{ session('status') }}</p>@endif

    <form method="POST" action="{{ route('login') }}">
        @csrf
        <div class="field">
            <label class="label" for="email">Email</label>
            <input id="email" class="input" type="email" name="email" value="{{ old('email') }}" required autofocus autocomplete="username"
                   placeholder="nama@email.com" @error('email') aria-invalid="true" aria-describedby="email-error" @enderror>
            <x-field-error name="email" />
        </div>
        <div class="field">
            <div class="field-row">
                <label class="label" for="password">Password</label>
                @if (Route::has('password.request'))<a class="link" href="{{ route('password.request') }}">Lupa password?</a>@endif
            </div>
            <x-password-input id="password" name="password" />
            <x-field-error name="password" />
        </div>
        <label class="check" style="margin-bottom:28px"><input type="checkbox" name="remember" checked> Ingat aku di perangkat ini</label>
        <button type="submit" class="btn btn-primary btn-block">Masuk</button>
    </form>
    <p class="auth-alt">Belum punya akun? <a class="link" href="{{ route('register') }}">Daftar</a></p>
</x-auth-layout>
