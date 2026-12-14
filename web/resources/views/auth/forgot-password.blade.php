<x-auth-layout title="Lupa password">
    <h1>Lupa password</h1>
    <p class="sub">Tulis emailmu. Kami kirim tautan untuk membuat password baru.</p>

    @if (session('status'))<p class="notice" role="status">{{ session('status') }}</p>@endif

    <form method="POST" action="{{ route('password.email') }}">
        @csrf
        <div class="field">
            <label class="label" for="email">Email</label>
            <input id="email" class="input" type="email" name="email" value="{{ old('email') }}" required autofocus autocomplete="username"
                   placeholder="nama@email.com" @error('email') aria-invalid="true" aria-describedby="email-error" @enderror>
            <x-field-error name="email" />
        </div>
        <button type="submit" class="btn btn-primary btn-block">Kirim tautan</button>
    </form>
    <p class="auth-alt">Sudah ingat? <a class="link" href="{{ route('login') }}">Masuk</a></p>
</x-auth-layout>
