<x-auth-layout title="Cek emailmu">
    <h1>Cek emailmu</h1>
    <p class="sub">Buka tautan yang kami kirim ke {{ auth()->user()->email }} untuk mulai memakai AEGIS.</p>

    @if (session('status') == 'verification-link-sent')
        <p class="notice" role="status">Tautan baru sudah dikirim. Cek juga folder spam.</p>
    @endif

    <form method="POST" action="{{ route('verification.send') }}">
        @csrf
        <button type="submit" class="btn btn-primary btn-block">Kirim ulang tautan</button>
    </form>
    <form method="POST" action="{{ route('logout') }}" class="auth-alt">
        @csrf
        Salah email? <button type="submit" class="text-btn">Keluar</button>
    </form>
</x-auth-layout>
