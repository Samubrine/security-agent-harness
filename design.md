# AEGIS: Design System dan Panduan UI

Dokumen acuan desain untuk AEGIS, platform SIEM + AI untuk pemilik server kecil. Ditulis dari mockup yang sudah difiksasi di kanvas desain [AEGIS mockup baseline](https://claude.ai/artifact/RiRRq8ugdCRPzZN9qWz5tA). Kalau mockup dan dokumen ini berbeda, mockup yang benar, lalu dokumen ini diperbarui.

Pemilik: Fayza Lathifah Humam (UI/UX), Kelompok 6 PBKK, Teknik Informatika ITS.

---

## 1. Untuk siapa dan untuk apa

**User utama:** orang yang mengurus 1 sampai 3 server sendirian dan tidak punya tim keamanan. Contohnya admin lab kampus, pemilik VPS, atau satu developer di tim kecil.

**Yang mereka butuhkan dari layar:**
1. Tahu dalam beberapa detik apakah servernya aman.
2. Tahu apa yang harus dikerjakan sekarang, dalam bahasa biasa.
3. Bisa percaya keputusan AI, karena alasannya terlihat dan bisa dikoreksi.

**Tujuan desain:** mudah dipakai dan cepat dipahami (*low time-to-use*). Setiap keputusan visual diuji dengan pertanyaan: *apakah ini membantu user bertindak lebih cepat?*

**Konsep produk yang harus terlihat di UI:** tiga lapis AEGIS.

| Lapis | Nama di UI | Di mana terlihat |
|---|---|---|
| 1 | SIEM mengumpulkan | Label `SIEM` di timeline Detail, grafik aktivitas, Server dan log |
| 2 | AI mengeskalasi | Label `AI` di timeline, badge risiko, status *Disaring AI* |
| 3 | AI menginvestigasi | Ringkasan AI, kartu *AI minta izin*, langkah perbaikan |

---

## 2. Prinsip desain

1. **Satu aksi utama per layar atau per baris.** Tombol teal penuh hanya untuk aksi utama (Tangani, Masuk, Mulai scan, Izinkan cek versi). Sisanya tombol garis.
2. **Bahasa biasa dulu, istilah teknis belakangan.** "Login SSH dicoba 3.412 kali", bukan "SSH brute force (T1110)". Istilah teknis boleh muncul di bukti log, bukan di judul.
3. **AI selalu menjelaskan dirinya.** Setiap yang disaring AI punya alasan singkat dan bisa ditandai sebagai ancaman. Setiap scan aktif minta izin dengan alasan, jaminan keamanan, dan durasi.
4. **Warna punya arti, dan artinya tidak boleh bertabrakan.** Lihat bagian 3.2.
5. **Angka harus konsisten antarhalaman.** Label menjelaskan apa yang dihitung ("Tinggi, belum ditangani", bukan "Risiko tinggi" saja).
6. **Tenang secara default, menonjol di satu tempat.** Glow dan gradient hanya di elemen yang memang perlu perhatian (kartu risiko, Ringkasan AI, kartu izin AI).

### Yang sengaja dihindari

Ini hasil review dan tidak dipakai lagi:

- Ikon di dalam kotak sebagai hiasan kartu.
- Dropdown dengan ikon segitiga. Pilihan sedikit memakai tombol pil (segmented).
- Header berbentuk alur panah. Ringkasan memakai kartu KPI.
- CTA "Tanya AI" yang berdiri sendiri di bagian bawah Beranda.
- Hero landing yang rata tengah.
- Kolom input kecil untuk tanya AI.
- Istilah analis di tampilan utama: MITRE, Technique ID, Rule ID, Assigned To.
- Peta dunia, diagram jalur serangan, atau grafik yang tidak bisa ditindaklanjuti.
- Search bar global. Pencarian diganti filter di Daftar alert.
- Teks label kecil abu-abu di bawah kontras 4,5:1.

---

## 3. Token

### 3.1 Warna dasar (tema gelap)

| Token | Hex | Pemakaian |
|---|---|---|
| `bg` | `#0E0D0F` | Latar halaman, latar input |
| `surface` | `#161418` | Panel dan kartu |
| `surface-2` | `#1F1D22` | Baris tabel, chip, isi dalam panel |
| `surface-3` | `#121113` | Panel sekunder (landing, auth, kartu lapis) |
| `rail` | `#1C1A1E` | Tombol sidebar tidak aktif |
| `border` | `#242127` | Garis panel, pemisah |
| `border-strong` | `#2E2B31` | Garis tombol, input, chip |
| `muted-line` | `#3A363D` | Penanda langkah belum aktif, switch mati |
| `text` | `#F4F3F2` | Teks utama |
| `text-2` | `#E7E5E4` | Isi tabel |
| `text-3` | `#C9C5CB` | Label form, teks sekunder kuat |
| `text-muted` | `#A9A5AB` | Subjudul, deskripsi |
| `text-faint` | `#8E8A90` | Keterangan, header tabel, label sumbu. Ini batas paling redup untuk teks. |

Glow latar halaman (semua halaman aplikasi):

```css
background:
  radial-gradient(900px 520px at 12% -8%, rgba(45,212,191,.09), transparent 70%),
  radial-gradient(700px 480px at 100% 0%, rgba(45,212,191,.05), transparent 70%),
  #0E0D0F;
```

### 3.2 Warna bermakna

Setiap warna hanya punya satu arti.

| Arti | Token | Nilai | Dipakai untuk |
|---|---|---|---|
| **Aksi, aman, AI** | `teal-500` | `#2DD4BF` | Tombol utama, tautan, status aman/terverifikasi, label AI, fokus |
| | `teal-300` | `#5EEAD4` | Teks tautan, aksen teks |
| | `teal-600` | `#14B8A6` | Garis kartu AI, garis timeline selesai |
| | `teal-900` | `#134E4A` / `#102523` | Latar penanda selesai, latar kartu AI |
| | `on-teal` | `#042F2E` | Teks di atas tombol teal |
| **Risiko tinggi** | `red-text` | `#FDA29B` | Teks/badge Tinggi |
| | `red-bg` | `rgba(240,68,56,.16)` | Latar badge Tinggi |
| | `red-card` | `linear-gradient(160deg,#7A271A,#4A1510)` + border `#912018` | Kartu KPI risiko tinggi |
| **Risiko sedang / menunggu** | `amber-text` | `#FEC84B` | Teks/badge Sedang, Menunggu bukti, label "Cukup" |
| | `amber-bg` | `rgba(247,144,9,.16)` | Latar badge Sedang |
| | `amber-card` | `linear-gradient(160deg,#93370D,#5A2208)` + border `#B54708` | Kartu KPI risiko sedang |
| **Risiko rendah / netral** | `grey-text` | `#C9C5CB` | Badge Rendah |
| | `grey-bg` | `rgba(169,165,171,.14)` | Latar badge Rendah |
| **Aman (kartu)** | `teal-card` | `linear-gradient(160deg,#115E59,#0A3532)` + border `#134E4A` | KPI Disaring AI, Server terverifikasi, Berhasil masuk 0 |

**Aturan:**
- Teal **tidak** dipakai untuk kategori serangan atau risiko Rendah.
- Oranye **tidak** dipakai untuk kategori serangan.
- Kategori data (jenis serangan di donut) memakai warna non-semantik:
  - Brute force SSH: biru `#93C5FD → #1D4ED8`
  - Pemindaian port: ungu `#C4B5FD → #7C3AED`
  - Probe web: abu kebiruan `#CBD5E1 → #64748B`

### 3.3 Tipografi

- **Inter** 300/400/500/600 untuk semua teks.
- **JetBrains Mono** 400 hanya untuk isi teknis yang asli: baris log, IP di bukti, perintah, nama server di ilustrasi.

| Peran | Ukuran / weight | Catatan |
|---|---|---|
| Hero landing | 72px / 400, tracking −0.045em, line-height 1.02 | Rata kiri |
| Judul seksi landing | 44px / 400, tracking −0.03em | |
| Judul halaman (H1 app) | 30px / 300, tracking −0.02em | |
| Angka KPI | 28px / 300, line-height 1 | |
| Judul panel (H2) | 16px / 400 | |
| Isi Ringkasan AI | 16px / 300, line-height 1.55, maks 82ch | |
| Teks isi | 14px / 400 | |
| Tabel | 13px (judul kejadian 14px) | |
| Chip, badge, keterangan | 12–13px | Minimum untuk teks yang harus dibaca |
| Label sidebar, keterangan sub | 12px | Hanya label pendek |

Tidak ada label ALL CAPS, tidak ada eyebrow di atas setiap judul, dan tidak ada satu kata yang diwarnai berbeda di dalam judul.

### 3.4 Bentuk dan jarak

| Token | Nilai | Dipakai |
|---|---|---|
| `radius-pill` | 999px | Tombol, chip, badge, input tanya AI, top bar, sidebar |
| `radius-xl` | 22px | Panel utama |
| `radius-lg` | 18px | Kartu KPI, composer AI |
| `radius-md` | 12–14px | Baris tabel, input form, kartu pilihan |
| `radius-frame` | 4px | Kartu lapis dengan bingkai sudut (landing) |
| Jarak antar panel | 16px | |
| Padding panel | 18px 22px | |
| Padding halaman | 14px 22px 24px | |
| Jarak baris tabel | `border-spacing: 0 6px` | Setiap baris berupa pil terpisah |

Ukuran app (console) dipadatkan dari mockup supaya KPI dan grafik Beranda muat satu layar laptop (viewport ±1536×730). Landing dan halaman masuk/daftar tetap memakai ukuran mockup.

Tidak memakai bayangan abu-abu umum. Kedalaman berasal dari perbedaan tone surface dan glow teal di elemen penting.

### 3.5 Gerak

- Transisi 120–200ms, `ease`, untuk melebarnya sidebar, membesarnya kolom tanya AI, switch, dan fokus.
- Pindah halaman memakai View Transitions: top bar diam, halaman lama memudar keluar, pil aktif di sidebar dan di filter bergeser ke posisi barunya.
- Visual menggambar dirinya sekali saat halaman dibuka: batang grafik naik dari sumbu, donut terisi dari kiri, bar skor terisi, angka KPI naik dari 0 (±700ms, `cubic-bezier(.2,.8,.2,1)`).
- Saat halaman dibuka, blok-blok (judul, tiap kartu KPI, tiap panel) naik dan memudar masuk berurutan dengan jeda 70ms (560ms). Isi blok (baris tabel, daftar tugas, timeline, legenda, grafik, angka) baru mulai setelah bloknya masuk, jadi tidak ada yang muncul sebelum wadahnya.
- Hover grafik: batang yang ditunjuk menyala dan batang lain meredup, dengan tooltip tanggal + jumlah alert. Di donut, segmen yang ditunjuk menebal dan sisanya meredup, tengah donut berganti ke nama jenis + persen + jumlah. Legenda terhubung ke segmen (hover atau fokus keyboard).
- Semua transisi dan animasi dimatikan pada `prefers-reduced-motion: reduce`.

---

## 4. Komponen

### 4.1 Kerangka aplikasi

- **Top bar:** pil `surface`, berisi logo perisai teal + "AEGIS" di kiri, lalu notifikasi (lonceng, titik teal kalau ada yang baru) dan avatar inisial di kanan. Tidak ada search.
- **Sidebar (rail):**
  - Tombol bulat 48×48 hanya berisi ikon. Saat di-hover atau saat fokus keyboard masuk, semua item melebar ke 164px dan menampilkan nama halaman.
  - Sidebar melebar di atas konten, dengan bayangan, dan tidak menggeser layout.
  - Item aktif berlatar `text` (`#F4F3F2`) dengan ikon gelap.
  - Urutan item: Beranda, Alert, Asisten AI, Investigasi, Server, lalu Pengaturan yang dipisah di bawah. Item muncul hanya kalau halamannya sudah ada (route terdaftar). Scan port belum punya halaman sendiri; pemeriksaan aktif dijalankan lewat Asisten AI dan Investigasi.
  - Setiap item punya `aria-label`.
- **Di HP (≤760px):**
  - Top bar jadi bilah datar selebar layar yang menempel di atas (latar semi-transparan dengan blur, garis bawah), bukan pil.
  - Sidebar pindah ke bawah sebagai tab bar: ikon di atas label 11px, item dibagi rata. Item aktif berwarna `teal-300` dengan pil `teal-deep` di belakang ikon.
  - Pengaturan tidak ada di tab bar; dibuka lewat menu avatar ("Pengaturan akun").
  - Tab bar memperhitungkan safe area (`env(safe-area-inset-bottom)`), dan konten diberi ruang di bawah supaya tidak tertutup.

### 4.2 Judul halaman

H1 + satu kalimat subjudul di kiri. Kontrol halaman, seperti filter waktu atau tombol keputusan, di kanan. Halaman turunan memakai tautan "‹ Nama induk" di atas H1.

### 4.3 Kartu KPI

```
[ikon 26px di lingkaran] Label
Angka besar                 [chip ›]
(opsional: bar / skala)
```

- Grid `repeat(auto-fit, minmax(200px, 1fr))`, gap 14px, tinggi minimal 108px.
- Ada empat tone: netral, merah, oranye, teal (bagian 3.2). Tone dipilih berdasarkan **arti angkanya**, bukan supaya baris kartunya terlihat bervariasi.
- Chip bisa berupa tautan ("Lihat ›", "Lihat alasannya ›").
- Label menyebut apa yang dihitung: "Tinggi, belum ditangani".
- **Skor keamanan:** angka /100 + label kualitas, bar gradient, dan skala Buruk / 60 / 80 / Baik. Warna ikut kategori: Baik (≥80) teal, Cukup (60–79) oranye, Buruk (<60) merah. Tombol "Rincian" membuka daftar pengurangannya.
  - Rumus (`App\Support\SecurityScore`, hanya membaca data): mulai 100, lalu dikurangi untuk yang masih menunggu owner. Alert tinggi belum ditangani −15 (maks −45), sedang −6 (maks −24), rendah −2 (maks −8). Alert tinggi yang dibiarkan lebih dari 24 jam −5 lagi (maks −15). Tekanan serangan −1 per 25 alert dalam 7 hari (maks −8). Alert yang sudah ditangani atau disaring AI tidak mengurangi skor.
  - Skor menggambarkan keadaan sekarang, jadi tidak ikut filter waktu. Kalau belum ada server terhubung dan belum ada alert, kartu menampilkan "–" dan penjelasan, bukan angka 100 yang tidak berarti.

### 4.4 Badge risiko dan status

- **Badge risiko:** pil dengan titik 6px + teks 13px. Varian: `b-high`, `b-med`, `b-low`, `b-ok` (lihat 3.2).
- **Status** ditulis sebagai teks, bukan badge. Teks status putih kalau perlu tindakan, abu-abu kalau tidak. Di bawahnya ada alasan singkat 12px.

### 4.5 Tombol

| Varian | Tampilan | Contoh |
|---|---|---|
| Utama | Latar teal, teks `#042F2E`, weight 500 | Tangani, Masuk, Buat akun, Izinkan cek versi |
| Sekunder | Latar `surface-2` atau transparan, garis `border-strong` | Lihat, Bukan ancaman, Cabut |
| Berbahaya | Transparan, garis `#912018`, teks `#FDA29B` | Hapus akun |

- Tinggi minimal 40px (32px untuk tombol di baris tabel).
- Teks tombol berupa kata kerja yang jelas, tanpa panah "→".

### 4.6 Tabel

- Header 14px `text-faint`. Setiap baris berupa pil `surface-2` dengan radius 12px.
- Kolom aksi selalu di paling kanan.
- Jumlah kolom 6 sampai 7. Kalau lebih, pindahkan isinya ke Detail.
- Sel kosong tidak memakai "-". Tulis artinya, misalnya "bukan serangan".

### 4.7 Ringkasan AI (`aicard`)

- Latar `surface`, ditambah gradient teal 16% dari kiri atas, border `#134E4A`, dan glow teal lembut.
- Label "Ringkasan AI" 13px teal dengan titik bercahaya.
- Isi berupa paragraf 18px/300, 2 sampai 3 kalimat, menjawab dua hal: *apa yang terjadi* dan *harus apa*.
- **Di Beranda:** di bawah paragraf ada daftar tugas. Setiap baris berisi badge risiko, kejadian, server, dampak ke skor (+18), dan tombol Tangani. Ini satu-satunya daftar tugas di Beranda.
  - Kejadian yang sama di server yang sama digabung jadi satu baris dengan penanda jumlah (3×). Tangani membuka yang terbaru.
  - "+N skor" adalah kenaikan skor kalau semua alert di baris itu dibereskan, dihitung dengan rumus 4.3 (`SecurityScore::gainFrom`). Kalau batas pengurangan membuat kenaikannya 0, angka itu tidak ditampilkan.
- **Di Detail:** di bawah paragraf ada composer tanya AI (4.8).

### 4.8 Composer tanya AI

- Kotak `bg` dengan border `border-strong`, radius 18px, selebar kartu.
- `textarea` 16px dengan placeholder berisi contoh pertanyaan. Saat fokus, tingginya membesar dari 28 ke 110px dan border berubah teal dengan cincin fokus.
- Baris bawah: chip pertanyaan cepat di kiri, tombol "Tanya" teal dengan ikon panah ke atas di kanan.
- Komponen `x-ai-composer`. Pertanyaan tidak dijawab di halaman itu: "Tanya" membuka chat baru di Asisten AI (mode Pendamping terpandu) dengan pertanyaan plus konteks kejadiannya (judul, server, waktu, ID alert), lalu langsung mengirimnya. Jawaban berjalan di chat, jadi halaman Detail tidak tertahan selama agen bekerja.

### 4.9 Timeline (perjalanan kejadian / scan)

- Penanda 28px:
  - **Selesai:** lingkaran `teal-900` dengan centang teal.
  - **Sekarang:** cincin teal dengan glow.
  - **Belum:** cincin `muted-line`.
- Garis penghubung teal untuk langkah yang sudah selesai, abu-abu untuk sisanya.
- Setiap langkah punya judul 15px, waktu di kanan, deskripsi 13px, dan tag lapis opsional (`SIEM`, `AI`).
- Komponen yang sama dipakai di Detail dan Scan.

### 4.10 Kartu izin AI

- Latar `#102523`, border teal, glow.
- Isi:
  - satu kalimat tentang apa yang akan dilakukan
  - daftar **Kenapa**, **Aman** (apa yang tidak akan diubah), dan **Durasi**
- Tombol: "Izinkan …" (utama) dan "Jangan".

### 4.11 Kontrol form

- **Input:** tinggi 46–50px, radius 12px, latar `bg` atau `surface-3`. Fokus ditandai outline teal 2px. Label selalu terlihat di atas input.
- **Password:** tombol teks "Lihat" di dalam input. Syarat password tampil langsung di bawahnya, dengan centang teal untuk syarat yang sudah terpenuhi.
- **Segmented (pil):** filter waktu, Risiko/Status/Server. Item aktif berlatar `text`. Jumlah per item ditulis kecil setelah labelnya.
- **Kartu pilihan (radio):** dipakai kalau tiap pilihan butuh penjelasan. Pilihan aktif berborder teal dengan latar `#102523`.
- **Switch:** 46×26. Saat nyala, latar teal dengan bulatan `#042F2E`. Pakai `role="switch"` + `aria-checked`.
- **Pratinjau akibat:** pengaturan yang efeknya susah dibayangkan langsung menampilkan akibatnya. Contoh: "Kamu akan menerima sekitar **8 alert per minggu**. 29 lainnya disaring AI."

### 4.12 Visual

- **Grafik batang:** batang biasa memakai gradient abu `#2A272D`. Batang yang perlu diperhatikan memakai gradient teal plus pil label ("+64%", "Puncak 1.020"). Label sumbu `text-faint`.
- **Donut setengah lingkaran:** 3 kategori dengan warna non-semantik dan jeda di antara segmen, total di tengah, legenda kotak 10px dengan warna yang sama.
- **Ilustrasi isometrik (landing dan auth):**
  - Kotak isometrik bertekstur titik teal dengan glow di bawahnya.
  - Tumpukan tiga lempeng berlabel SIEM / AI eskalasi / AI investigasi dengan perisai di atasnya. Server mengalirkan log lewat garis putus-putus.
  - Ilustrasi selalu menggambarkan cara kerja produk, bukan hiasan.
- **Bingkai sudut:** sudut L teal 14px, dipakai di landing (hero, kartu lapis, CTA) dan panel auth.

---

## 5. Halaman

Alur utama: **Landing → Daftar → Pemakaian pertama → Beranda → Detail → (Scan / Server / Pengaturan)**.

| Halaman | File | Isi utama |
|---|---|---|
| Landing | `Landing.dc.html` | Hero rata kiri dengan ilustrasi. 3 kartu masalah (bento, satu kartu teal "99%"). 3 lapis cara kerja dengan potongan UI. "AI yang tahu batasnya" (4 prinsip). Untuk siapa. CTA. |
| Masuk | `Login.dc.html` | Layar terbagi: form (email, password + Lihat, lupa password, ingat aku) dan panel ilustrasi |
| Daftar | `Signup.dc.html` | Form (nama, email, password + syarat langsung, pernyataan kepemilikan server) dan panel 3 langkah dengan langkah 1 menyala |
| Pemakaian pertama | `Mulai.dc.html` | 3 langkah dan kartu kosong bergaris putus "akan muncul setelah log pertama masuk". Implementasi: tampil di Beranda selama belum ada alert dan server belum terdaftar atau belum punya token log. Langkahnya: daftarkan server (form yang sama dengan Server dan log), hubungkan log, tunggu alert pertama. Langkah 2 berupa tombol "Hubungkan log {alias}" ke halaman Hubungkan log server terbaru. |
| Beranda | `Main.dc.html` | Sapaan + filter waktu. KPI (Skor, Tinggi belum ditangani, Sedang belum ditangani, Disaring AI). Grafik aktivitas + donut jenis serangan, tepat di bawah KPI. Ringkasan AI + daftar tugas. Tabel "Baru disaring AI" (alasan + Tandai ancaman). |
| Daftar alert | `Alerts.dc.html` | Filter pil Risiko/Status/Server dengan jumlah. Tabel lengkap dengan status + alasan. Pagination. |
| Detail | `Detail.dc.html` | "‹ Daftar alert" + judul + badge risiko + keputusan (Bukan ancaman / Tandai selesai). KPI. Ringkasan AI + composer. Grafik + timeline. Bukti log + langkah perbaikan. |
| Scan | `Scan.dc.html` | Input perintah + chip. Hasil scan terakhir (KPI). Port yang terbuka. Kartu izin AI + timeline scan. |
| Server dan log | `Servers.dc.html` | KPI. Tabel server (badge kepemilikan, Kelola / Lanjutkan). Form tambah server dengan pilihan bukti kepemilikan. Upload log manual. Implementasi (`/servers`): KPI, tabel server dengan kepemilikan, pengirim log, alert 7 hari, dan "Lihat alert". "Tambah server" berupa dropdown berisi alamat yang ditemukan otomatis (`App\Support\ServerCandidates`): host lab dari scope yang ditandatangani, alamat jaringan komputer tempat AEGIS berjalan (yang dipakai rute utama ditandai "jaringan utama"), dan alamat perangkat yang sedang dipakai user, ditambah "Tulis sendiri…". Memilih mengisi nama dan alamat, keduanya tetap bisa diubah. Tidak ada yang dipindai. Menyimpan mengikuti aturan `POST /api/v1/servers` tim: password dikonfirmasi, jenis server ditentukan dari alamat (IP privat/loopback atau nama container jadi `docker_local`, IP publik/domain jadi `external`, selain itu ditolak), belum diverifikasi (pernyataan pemilik), dan tercatat di audit log. Setelah tersimpan, user langsung dibawa ke Hubungkan log. Baris server tanpa token punya tombol "Hubungkan log". Baris server yang belum terverifikasi punya tombol "Verifikasi" yang membuka dialog (`servers/partials/verify-dialog`, `verify-server.js`). Server lokal/Docker memakai password sebagai persetujuan pemilik (OWN-06). Server external memakai file token di `https://{alamat}/.well-known/aegis-verify.txt` (OWN-02); token diambil dari `POST /servers/{id}/challenge`, yang memakai ulang token yang masih berlaku. Keduanya lalu memanggil `POST /api/v1/servers/{id}/verify` milik tim. Verifikasi membuat scope bertanda tangan milik akun itu, jadi Investigasi dan Asisten AI hanya bisa memeriksa server yang sudah terverifikasi. Kalau scan ditolak karena server belum terverifikasi (OWN-04), pesan tim yang berbahasa Inggris ditampilkan dalam bahasa Indonesia oleh `App\Support\ScanRefusal` lewat `x-scan-refusal`, di flash Investigasi dan di langkah alat di chat, dengan tautan "Verifikasi {alias} ›" ke `/servers?verifikasi={alias}`, yang langsung membuka dialognya. Upload log manual belum lewat web. |
| Hubungkan log | (baru) | `/servers/{id}/log`, satu halaman dari "log apa" sampai "alert pertama masuk". Status hidup di atas (Belum terhubung / Menunggu alert pertama… / Aktif · alert terakhir diterima …), di-poll tiap 5 detik dari `GET /api/v1/servers/{id}/tokens` (`last_used_at`). Langkah: (1) pilih jenis log, yaitu login SSH, web server, atau container Docker, dengan lokasi umum yang bisa diubah; (2) buat atau cabut token lewat `/api/v1/servers/{id}/tokens` dengan password di dialog, dan token serta secret hanya tampil sekali di memori halaman; (3) env var bernama sesuai alias (Linux/macOS atau Windows, default Linux), `aegis-{alias}.yaml` untuk collector (Salin/Download), dan `harness siem run`; (4) perintah `harness siem replay … --send` untuk alert uji. Status "Aktif" berarti ada alert yang diterima, karena collector tidak punya heartbeat. |
| Asisten AI | (tidak ada di mockup) | Chat dengan agen. Daftar chat di kiri yang bisa disembunyikan; sapaan, kotak pesan, pilihan mode, dan saran pertanyaan umum yang tidak menyebut server tertentu. Selama agen bekerja, langkah-langkahnya tampil langsung. Kartu izin (4.10) dan cek fakta muncul di jawaban. Kalau server AI gagal, jawaban diganti kartu penjelasan dengan tombol "Kirim ulang". |
| Investigasi | (tidak ada di mockup) | Ruang kerja hasil harness: tab Ringkasan, Temuan, Bukti, Jejak, Aktivitas, Laporan, dan form "Investigasi baru". Selama investigasi berjalan, tampil waktu berjalan dan penjelasan tahapnya. |
| Pengaturan | `Settings.dc.html` | Daftar isi di kiri. Notifikasi. AI (otoritas AI + pratinjau, izin scan, alasan, model, bahasa). Scan otomatis. Akun dan akses (2FA, token API). Hapus akun. Status "Tersimpan". |

---

## 6. Bahasa dan penulisan

- **Bahasa Indonesia sehari-hari, sapaan "kamu".** Kalimat aktif, singkat, huruf kapital hanya di awal kalimat (sentence case).
- **Kosakata tetap.** Kata yang sama dipakai di semua tempat:

| Konsep | Kata yang dipakai | Bukan |
|---|---|---|
| Alert yang butuh tindakan | Belum ditangani | Baru, Open |
| Disaring otomatis | Disaring AI | Ditangani AI, Auto-closed |
| Ditutup user | Selesai (tombol: Tandai selesai) | Sudah ditangani, Resolved |
| Membuka tindakan | Tangani | Resolve |
| Kontrol AI | Otoritas AI: Rendah / Sedang / Tinggi | Ketat/Longgar |
| Tingkat risiko | Tinggi / Sedang / Rendah | Critical/High/Medium |

- **Judul kejadian = apa yang terjadi + angka**, misalnya "Login SSH dicoba 3.412 kali".
- **Pesan error menjelaskan apa yang salah dan cara memperbaikinya.** Tidak meminta maaf dan tidak samar.
- **Keadaan kosong mengajak bertindak**, misalnya "Daftarkan server pertamamu".
- **Teks tombol sama dengan hasilnya.** Tombol "Tandai selesai" menghasilkan status "Selesai".

---

## 7. Aksesibilitas

- Kontras teks minimal 4,5:1. `#8E8A90` di atas `#161418` adalah batas paling redup. Jangan pakai `#6B676E` untuk teks yang harus dibaca.
- Tidak ada informasi yang hanya disampaikan lewat warna. Badge selalu berisi teks, dan langkah timeline selalu punya label.
- Fokus keyboard terlihat: outline atau cincin teal. Sidebar juga melebar saat fokus masuk.
- Grafik dan ilustrasi punya `role="img"` + `aria-label` yang menyebut isinya.
- Target klik minimal 32px, idealnya 40px ke atas.
- `prefers-reduced-motion` dihormati.

---

## 8. Catatan implementasi (Laravel + Blade + Alpine)

- **Token di CSS biasa:** semua token bagian 3 adalah custom property di `web/resources/css/ui.css` (`--surface`, `--surface-2`, `--teal-500`, `--radius-xl`, dan seterusnya). Tidak memakai Tailwind. Interaksi kecil memakai Alpine.js.
- **Teks dari backend:** label langkah agen, isi jawaban AI, ringkasan dan alasan dari pipeline datang dari backend tim, sebagian masih bahasa Inggris. UI tidak menerjemahkannya; formatnya perlu disepakati dengan tim AI.
- **Komponen Blade:**

  | Komponen | Dari bagian |
  |---|---|
  | `x-kpi-card` (props: tone, icon, label, value, chip, href) | 4.3 |
  | `x-badge` (props: level) | 4.4 |
  | `x-ai-summary` | 4.7 |
  | `x-ai-composer` (props: context, chips, placeholder) | 4.8 |
  | `x-timeline` | 4.9 |
  | `x-permission-card` | 4.10 (belum jadi komponen; kartu izin di chat ada di `chat/partials/pending-action`) |
  | `x-segmented` | 4.11 |
  | `x-switch` | 4.11 (belum dibuat, menunggu Pengaturan notifikasi dan AI) |
  | `x-option-card` | 4.11 (belum dibuat) |

- **CSP:** server mengirim Content-Security-Policy tanpa `'unsafe-inline'` untuk script. Jangan pakai `onclick=` atau `<script>` inline tanpa nonce. Script inline memakai `nonce="{{ $cspNonce }}"` (lihat `partials/head-js`), dialog dibuka/ditutup lewat `data-dialog-open="id"`, `data-dialog-close`, dan `data-backdrop-close` (di `app.js`), dan kontrol yang butuh JavaScript diberi kelas `needs-js`.
- **Interaksi:**
  - Filter Daftar alert berupa tautan biasa (query string), jadi jumlahnya selalu dihitung ulang server.
  - Asisten AI memakai streaming respons (NDJSON): setiap langkah agen dikirim begitu terjadi.
- **Angka harus satu sumber.** Hitungan KPI, filter, dan pratinjau pengaturan diambil dari query yang sama supaya tidak bertentangan.
- **Data yang masih contoh:** angka seperti 99%, 8.912 event, dan alasan AI di mockup belum berasal dari data sungguhan. Format alasan AI perlu disepakati dengan tim AI: satu kalimat yang bisa dibaca user dan merujuk ke bukti.
