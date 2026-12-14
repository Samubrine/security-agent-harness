@php($signedIn = auth()->check())
<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="dark">
    <title>AEGIS: server kecil, dijaga seperti punya tim keamanan</title>
    <meta name="description" content="AEGIS membaca log servermu, AI menyaring yang aman, dan kamu cuma diberi tahu yang benar-benar perlu diurus.">
    <link rel="icon" href="/favicon.svg" type="image/svg+xml">
    @include('partials.head-js')
    @vite(['resources/css/ui.css', 'resources/js/app.js'])
</head>
<body class="ui landing">
<svg width="0" height="0" style="position:absolute" aria-hidden="true">
    <symbol id="i-lock" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/></symbol>
    <symbol id="i-server" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4.5" width="16" height="6.5" rx="2"/><rect x="4" y="13" width="16" height="6.5" rx="2"/></symbol>
    <symbol id="i-chat" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M5 5h14v10H9l-4 4z"/><path d="M9 9h6M9 12h4"/></symbol>
    <symbol id="i-shield" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7.5 2.8v5.7c0 4.3-3 7.6-7.5 9.5-4.5-1.9-7.5-5.2-7.5-9.5V5.8z"/><path d="M9.5 12h5"/></symbol>
</svg>
<a class="skip-link" href="#main">Langsung ke isi</a>

<div class="wrap">
    <header class="lnav">
        <a class="logo" href="{{ route('home') }}">
            <svg class="logo-mark" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l7.5 2.8v5.7c0 4.3-3 7.6-7.5 9.5-4.5-1.9-7.5-5.2-7.5-9.5V5.8z" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/></svg>
            <span>AEGIS</span>
        </a>
        <nav aria-label="Bagian halaman">
            <a href="#cara-kerja">Cara kerja</a>
            <a href="#keamanan">Keamanan</a>
            <a href="#untuk-siapa">Untuk siapa</a>
        </nav>
        <div class="actions">
            @if ($signedIn)
                <a class="btn btn-primary btn-sm" href="{{ route('alerts.index') }}">Buka daftar alert</a>
            @else
                <a class="btn btn-ghost btn-sm" href="{{ route('login') }}">Masuk</a>
                <a class="btn btn-primary btn-sm" href="{{ route('register') }}">Daftarkan server</a>
            @endif
        </div>
    </header>

    <main id="main">
        <section class="hero">
            <div>
                <h1>Server kecil, dijaga seperti punya tim keamanan.</h1>
                <p class="lead">AEGIS membaca log servermu, AI menyaring yang aman, dan kamu cuma diberi tahu yang benar-benar perlu diurus. Dengan bahasa biasa, bukan istilah analis.</p>
                <div class="ctas">
                    @if ($signedIn)
                        <a class="btn btn-primary" href="{{ route('alerts.index') }}">Buka daftar alert</a>
                    @else
                        <a class="btn btn-primary" href="{{ route('register') }}">Daftarkan server</a>
                    @endif
                    <a class="btn btn-ghost" href="#cara-kerja">Lihat cara kerja</a>
                </div>
                <p class="fine">Siap dalam sekitar 5 menit.</p>
            </div>
            <div class="framed hero-art"><span class="corner-b"></span>@include('partials.iso-art')</div>
        </section>

        <section class="section" aria-labelledby="masalah">
            <div class="section-head">
                <h2 id="masalah">Keamanan server itu melelahkan kalau dikerjakan sendiri.</h2>
                <p>Pemilik server kecil jarang punya waktu membaca log, apalagi memahami alat yang dibuat untuk analis keamanan.</p>
            </div>
            <div class="bento">
                <article class="card">
                    <pre class="logs" aria-hidden="true">13:40:12 sshd Failed password for root from 198.51.100.23
13:40:12 sshd Failed password for root from 198.51.100.23
13:40:13 sshd Invalid user admin from 198.51.100.23
13:40:13 nginx GET /wp-login.php 404
13:40:14 sshd Failed password for root from 198.51.100.23
13:40:14 nginx GET /.env 404
13:40:15 sshd Failed password for root from 198.51.100.23</pre>
                    <h3>Ribuan baris log tiap hari</h3>
                    <p>Serangan sungguhan tenggelam di antara ribuan percobaan biasa yang tidak berbahaya.</p>
                </article>
                <article class="card">
                    <div class="jargon" aria-hidden="true"><span>MITRE T1110</span><span>CVSS 7.5</span><span>IOC</span><span>SIGMA rule</span><span>TTP</span><span>EPSS</span><span>YARA</span><span>SOAR playbook</span><span>correlation id</span></div>
                    <h3>Alat yang bicara bahasa analis</h3>
                    <p>SIEM biasa mengandaikan kamu punya tim SOC. Kebanyakan pemilik server tidak punya.</p>
                </article>
                <article class="card is-teal">
                    <span class="big-num">99%</span>
                    <h3>event disaring otomatis</h3>
                    <p>Dari 8.912 event di server demo minggu ini, hanya 2 yang perlu dicek manusia. Sisanya disaring AI, lengkap dengan alasannya.</p>
                </article>
            </div>
        </section>

        <section class="section" id="cara-kerja" aria-labelledby="lapis">
            <div class="section-head">
                <h2 id="lapis">Tiga lapis yang bekerja, kamu yang memutuskan.</h2>
                <a class="btn btn-ghost" href="{{ $signedIn ? route('alerts.index') : route('register') }}">{{ $signedIn ? 'Buka daftar alert' : 'Coba sekarang' }}</a>
            </div>
            <div class="layers">
                <article class="layer framed"><span class="corner-b"></span>
                    <small>Lapis 1</small>
                    <h3>SIEM mengumpulkan</h3>
                    <p>Log SSH, web, dan sistem dari semua servermu masuk ke satu tempat dan dibaca terus-menerus.</p>
                    <div class="snip mono" aria-hidden="true">auth.log <span class="up">+610</span> baris / 5 menit<br>access.log <span class="up">+84</span> baris / 5 menit<br>syslog <span class="up">+12</span> baris / 5 menit</div>
                </article>
                <article class="layer framed"><span class="corner-b"></span>
                    <small>Lapis 2</small>
                    <h3>AI mengeskalasi</h3>
                    <p>AI memisahkan pola berbahaya dari keramaian biasa, lalu memberi tingkat risiko.</p>
                    <div class="snip" aria-hidden="true">
                        <div class="snip-row"><x-badge level="tinggi" /> Brute force SSH</div>
                        <div class="snip-row"><x-badge level="rendah" label="Disaring" /> Scan port biasa</div>
                    </div>
                </article>
                <article class="layer framed"><span class="corner-b"></span>
                    <small>Lapis 3</small>
                    <h3>AI menginvestigasi</h3>
                    <p>AI memeriksa server dengan izinmu, lalu menjelaskan apa yang terjadi dan apa yang harus dilakukan.</p>
                    <div class="snip ai" aria-hidden="true">Login password masih aktif di server-lab. Matikan dulu, lalu blokir IP penyerang.
                        <div style="margin-top:12px"><span class="btn btn-primary btn-sm">Tangani</span></div></div>
                </article>
            </div>
        </section>

        <section class="section" id="keamanan" aria-labelledby="batas">
            <div class="principles">
                <div>
                    <h2 id="batas">AI yang tahu batasnya.</h2>
                    <p>Alat keamanan yang ceroboh bisa jadi masalah baru. AEGIS dibuat dengan batasan yang jelas.</p>
                </div>
                <ul>
                    <li><svg class="ico" aria-hidden="true"><use href="#i-lock"/></svg><strong>Tidak memindai tanpa izin</strong><span>Setiap scan aktif menunggu persetujuanmu, lengkap dengan alasan dan durasinya.</span></li>
                    <li><svg class="ico" aria-hidden="true"><use href="#i-server"/></svg><strong>Hanya server milikmu</strong><span>Kepemilikan dibuktikan dulu, supaya AEGIS tidak bisa dipakai memindai server orang lain.</span></li>
                    <li><svg class="ico" aria-hidden="true"><use href="#i-chat"/></svg><strong>Setiap keputusan ada alasannya</strong><span>Yang disaring AI tetap bisa kamu lihat dan koreksi kalau menurutmu salah.</span></li>
                    <li><svg class="ico" aria-hidden="true"><use href="#i-shield"/></svg><strong>Log bisa tetap di servermu</strong><span>Pilih model AI yang jalan di servermu sendiri kalau tidak ingin data keluar.</span></li>
                </ul>
            </div>
        </section>

        <section class="section" id="untuk-siapa" aria-labelledby="siapa">
            <h2 class="big" id="siapa">Dibuat untuk yang mengurus server sendirian.</h2>
            <div class="audience">
                <div><strong>Admin lab kampus</strong><span>Beberapa server praktikum yang sering jadi sasaran scan dari luar.</span></div>
                <div><strong>Pemilik VPS</strong><span>Satu atau dua VPS untuk web, bot, atau proyek pribadi.</span></div>
                <div><strong>Tim kecil tanpa ahli keamanan</strong><span>Startup atau UMKM yang servernya diurus satu developer.</span></div>
            </div>
        </section>

        <section class="section" aria-labelledby="mulai" style="padding-top:20px">
            <div class="cta framed"><span class="corner-b"></span>
                <div>
                    <h2 id="mulai">Daftarkan server pertamamu.</h2>
                    <p>Sekitar 5 menit, lalu AEGIS mulai berjaga.</p>
                </div>
                <a class="btn btn-primary" href="{{ $signedIn ? route('alerts.index') : route('register') }}">{{ $signedIn ? 'Buka daftar alert' : 'Daftarkan server' }}</a>
            </div>
        </section>
    </main>

    <footer class="lfoot"><span>AEGIS, proyek PBKK Kelompok 6, Teknik Informatika ITS</span><span>{{ now()->year }}</span></footer>
</div>
</body>
</html>
