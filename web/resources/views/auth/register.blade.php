<x-auth-layout title="Buat akun">
    <h1>Buat akun</h1>
    <p class="sub">Setelah ini kamu langsung mendaftarkan server pertama.</p>

    <form method="POST" action="{{ route('register') }}" x-data="{ pw: '' }">
        @csrf
        <div class="field">
            <label class="label" for="name">Nama</label>
            <input id="name" class="input" type="text" name="name" value="{{ old('name') }}" required autofocus autocomplete="name"
                   placeholder="Nama kamu" @error('name') aria-invalid="true" aria-describedby="name-error" @enderror>
            <x-field-error name="name" />
        </div>
        <div class="field">
            <label class="label" for="email">Email</label>
            <input id="email" class="input" type="email" name="email" value="{{ old('email') }}" required autocomplete="username"
                   placeholder="nama@email.com" @error('email') aria-invalid="true" aria-describedby="email-error" @enderror>
            <x-field-error name="email" />
        </div>
        <div class="field">
            <label class="label" for="password">Password</label>
            <x-password-input id="password" name="password" autocomplete="new-password" placeholder="Buat password" model="pw" />
            <ul class="reqs" aria-label="Syarat password">
                <li :class="{ 'is-met': pw.length >= 15 }">Minimal 15 karakter</li>
                <li>Boleh berupa kalimat, tidak perlu huruf besar, angka, atau simbol</li>
                <li>Belum pernah bocor di internet (kami cek saat kamu daftar)</li>
            </ul>
            <x-field-error name="password" />
        </div>
        <div class="field" style="margin-bottom:28px">
            <label class="check"><input type="checkbox" name="ownership" value="1" required @checked(old('ownership')) @error('ownership') aria-invalid="true" aria-describedby="ownership-error" @enderror>
                Aku hanya akan mendaftarkan server milikku sendiri atau yang aku punya izin untuk menjaganya.</label>
            <x-field-error name="ownership" />
        </div>
        <button type="submit" class="btn btn-primary btn-block">Buat akun</button>
    </form>
    <p class="auth-alt">Sudah punya akun? <a class="link" href="{{ route('login') }}">Masuk</a></p>

    <x-slot:art>
        <div style="max-width:620px">
            <h2>Siap dalam sekitar 5 menit</h2>
            <p class="lead">Tiga langkah, lalu AEGIS mulai berjaga.</p>
            <ol class="steps">
                <li class="is-now"><span class="num">1</span><div><strong>Buat akun</strong><span>Nama, email, dan password.</span></div><em>sekarang</em></li>
                <li><span class="num">2</span><div><strong>Daftarkan dan buktikan servermu</strong><span>Supaya AEGIS tidak dipakai memindai server orang lain.</span></div></li>
                <li><span class="num">3</span><div><strong>Jalankan scan pertama</strong><span>AI memeriksa port yang terbuka dan menjelaskan risikonya.</span></div></li>
            </ol>
        </div>
    </x-slot:art>
</x-auth-layout>
