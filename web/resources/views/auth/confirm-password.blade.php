<x-auth-layout title="Konfirmasi password">
    <h1>Konfirmasi password</h1>
    <p class="sub">Bagian ini butuh passwordmu sekali lagi.</p>

    <form method="POST" action="{{ route('password.confirm') }}">
        @csrf
        <div class="field" style="margin-bottom:28px">
            <label class="label" for="password">Password</label>
            <x-password-input id="password" name="password" autofocus />
            <x-field-error name="password" />
        </div>
        <button type="submit" class="btn btn-primary btn-block">Lanjutkan</button>
    </form>
</x-auth-layout>
