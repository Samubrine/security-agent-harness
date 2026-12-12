# Penjelasan Demo: Tugas Pertemuan 11 dan 12 (PBKK)

**Aplikasi:** AEGIS, branch `pertemuan-12`
**Versi:** Laravel 13.39.0, Livewire 3.8.12, Sanctum 4, highlight.js 11, SQLite

| Tugas | Judul | Hasil | Alamat |
|---|---|---|---|
| Pertemuan 11 | Secure LLM Chat API Hub | REST API berproteksi token | `/api/login`, `/api/chat-ai`, `/api/chat-ai/stream` |
| Pertemuan 12 | Secure & Reactive AI Chat Hub | Halaman chat Livewire | `/workspace` |

**Daftar isi**

1. [Gambaran besar](#1-gambaran-besar)
2. [Database](#2-database)
3. [Pertemuan 11](#3-pertemuan-11-secure-llm-chat-api-hub)
4. [Pertemuan 12](#4-pertemuan-12-secure--reactive-ai-chat-hub)
5. [Perjalanan satu pesan dari awal sampai akhir](#5-perjalanan-satu-pesan-dari-awal-sampai-akhir)
6. [Pengujian otomatis](#6-pengujian-otomatis)
7. [Skenario demo](#7-skenario-demo)
8. [Pertanyaan yang mungkin muncul](#8-pertanyaan-yang-mungkin-muncul)
9. [Keterbatasan](#9-keterbatasan)

---

## 1. Gambaran besar

Kalimat pembuka yang bisa dipakai:

> "Kedua tugas ini memakai satu otak yang sama, yaitu `ChatService`. Pertemuan 11 membukanya sebagai REST API, Pertemuan 12 membukanya sebagai halaman Livewire. Logika simpan pesan, panggil LLM, dan fallback hanya ditulis satu kali."

```mermaid
flowchart TB
    subgraph P11["Pertemuan 11"]
        A[Klien API<br/>curl / Postman] -->|Bearer token| B[auth:sanctum + throttle]
        B --> C[ChatAiRequest<br/>validasi]
        C --> D[ChatAiController]
    end
    subgraph P12["Pertemuan 12"]
        E[Browser] -->|session login Breeze| F[Workspace]
        F --> G[ChatSidebar]
        F --> H[ChatBox]
        F --> I[CodePanel]
    end
    D --> S[ChatService]
    H --> S
    S --> L[LlmGateway]
    L -->|1. utama| O[(Ollama lokal)]
    L -.->|2. fallback| N[(Senopati AI ITS)]
    S --> DB[(users, chat_sessions, chat_messages)]
    I --> DB
    G --> DB
```

Pembagian tanggung jawab:

| Lapisan | Berkas | Tugas |
|---|---|---|
| Rute | `routes/api.php`, `routes/web.php` | Menentukan URL dan middleware |
| Validasi API | `app/Http/Requests/Api/` | Aturan input |
| Controller API | `app/Http/Controllers/Api/` | Menerima request, memilih kode status |
| Bentuk respons | `app/Http/Resources/ChatAiResource.php` | Bentuk JSON |
| Komponen UI | `app/Livewire/` | Tampilan reaktif |
| **Layanan chat** | `app/Services/Chat/ChatService.php` | Satu giliran chat: kunci, simpan, panggil model, simpan |
| **Gerbang LLM** | `app/Services/Llm/LlmGateway.php` | Ollama, streaming, fallback, retry |
| Parser kode | `app/Support/CodeBlocks.php` | Mengambil blok kode dari jawaban |
| Konfigurasi | `config/llm.php` | Model, alamat, timeout, system prompt |

Catatan: aplikasi ini juga punya halaman `/chat` (agen dengan alat pemindaian) dari tugas sebelumnya. Halaman itu **bukan** bagian dari demo ini, memakai konfigurasi sendiri (`config/agent.php`), dan tetap berjalan seperti semula.

---

## 2. Database

Tidak ada skema chat baru. Tabel lama dipakai ulang.

```mermaid
erDiagram
    users ||--o{ chat_sessions : "punya"
    users ||--o{ personal_access_tokens : "punya"
    chat_sessions ||--o{ chat_messages : "berisi"
```

| Tabel | Kolom penting | Keterangan |
|---|---|---|
| `users` | `email`, `password` | Model `User` ditambah trait `HasApiTokens` |
| `personal_access_tokens` | `token` (hash) | **Baru**, dari Sanctum |
| `chat_sessions` | `user_id`, `title`, `session_uuid` | Satu percakapan |
| `chat_messages` | `role`, `content`, `sequence_number`, `token_count`, `model_used` | Satu baris per pesan |

Perubahan database hanya dua migrasi:

- `2026_11_30_120417_create_personal_access_tokens_table.php`
- `2026_11_30_130000_add_model_used_to_chat_messages_table.php` (kolom `model_used`, *nullable*)

Pemilik pesan ditelusuri lewat relasi: `chat_messages` → `chat_sessions.user_id` → `users`.

`token_count`:

- Baris **user**: awalnya perkiraan (jumlah karakter dibagi 4). Setelah model menjawab, diganti dengan jumlah token prompt yang dilaporkan model. Angka ini **mencakup system prompt dan riwayat**, bukan hanya kalimat yang diketik.
- Baris **assistant**: jumlah token jawaban dari model (perkiraan jika model tidak melaporkan).
- Jumlah kedua baris = token yang terpakai pada satu giliran.

---

## 3. Pertemuan 11: Secure LLM Chat API Hub

### 3.1 Sanctum dan login token

**Ketentuan:** pasang Sanctum, buat `POST /api/login` yang mengembalikan token *plain text*.

**Berkas:** `app/Http/Controllers/Api/AuthTokenController.php`

```php
$provider = Auth::guard('web')->getProvider();
$user = $provider->retrieveByCredentials($request->only('email'));

if ($user === null || ! $provider->validateCredentials($user, $request->only('password'))) {
    return response()->json(['status' => 'error', 'message' => __('auth.failed')], 401);
}

return response()->json(['status' => 'success', 'data' => [
    'token' => $user->createToken('api')->plainTextToken,
    'token_type' => 'Bearer',
]]);
```

**Cara kerja:**

1. `LoginRequest` memastikan `email` dan `password` terisi.
2. User dicari lewat email, lalu password dicocokkan dengan hash di database. Tidak dibuat sesi login, karena API bersifat *stateless*.
3. Jika salah, balasannya 401 dengan pesan yang sama untuk email salah maupun password salah.
4. Jika benar, `createToken()` membuat token. Teks aslinya hanya muncul **sekali** di respons ini. Database menyimpan **hash**-nya.
5. Rute dibatasi `throttle:6,1` (maksimal 6 percobaan per menit) untuk menahan *brute force*.

### 3.2 Endpoint terproteksi

**Ketentuan:** `POST /api/chat-ai` di dalam grup `auth:sanctum`.

**Berkas:** `routes/api.php`

```php
Route::post('/login', [AuthTokenController::class, 'store'])->middleware('throttle:6,1');

Route::middleware(['auth:sanctum', 'throttle:30,1'])->group(function () {
    Route::post('/chat-ai', [ChatAiController::class, 'store']);
    Route::post('/chat-ai/stream', [ChatAiController::class, 'stream']);
});
```

- Tanpa header `Authorization: Bearer <token>` yang sah, balasannya **401**.
- `bootstrap/app.php` memaksa galat pada `api/*` dikirim sebagai JSON.
- Autentikasi saja tidak cukup. Jika `session_id` milik orang lain dikirim, kueri `ChatSession::whereBelongsTo($request->user())->findOrFail($id)` menghasilkan **404**.

### 3.3 Validasi dengan Form Request

**Ketentuan:** `prompt` wajib, string, maksimal 1000 karakter.

**Berkas:** `app/Http/Requests/Api/ChatAiRequest.php`

```php
return [
    'prompt' => ['required', 'string', 'max:'.ChatService::MAX_PROMPT_CHARS], // 1000
    'session_id' => ['nullable', 'integer'],
];
```

- Validasi berjalan **sebelum** controller. Input yang salah tidak menyentuh database maupun LLM.
- Balasannya **422** berisi pesan per field.
- Batas 1000 disimpan sebagai satu konstanta, dipakai juga oleh Livewire di Pertemuan 12.

### 3.4 Memanggil LLM lewat Laravel HTTP Client

**Ketentuan:** Ollama lokal, model dari konfigurasi, `Http::timeout(30)`, try/catch dengan pesan ramah.

**Berkas:** `app/Services/Llm/LlmGateway.php`, `config/llm.php`

```php
$response = Http::timeout($config['timeout'])          // 30 detik
    ->connectTimeout(self::CONNECT_TIMEOUT)            // 3 detik
    ->acceptJson()
    ->withOptions($streaming ? ['stream' => true, 'read_timeout' => $config['timeout']] : [])
    ->post($config['base_url'].'/api/chat', [
        'model' => $config['model'],
        'messages' => $messages,
        'stream' => $streaming,
    ]);
```

- Endpoint yang dipakai `/api/chat` (menerima daftar pesan, sehingga riwayat percakapan ikut terkirim).
- Yang dikirim: system prompt ditambah maksimal 12 pesan terakhir, termasuk prompt baru (`CHAT_HISTORY_MESSAGES`).
- Alamat, model, dan timeout diatur lewat `.env`. Bawaan model `qwen3:14b`.
- Model *reasoning* membungkus pikirannya dalam `<think>...</think>`. Bagian itu dipisahkan ke kolom `reasoning` dan tidak ditampilkan sebagai jawaban.
- Jawaban kosong dianggap gagal.

**Penanganan galat** (`ChatAiController::store`):

| Kejadian | Kode | Pesan |
|---|---|---|
| Percakapan masih menunggu jawaban | 409 | Diminta menunggu |
| Semua model gagal | 503 | Pesan ramah, prompt tetap tersimpan |
| Galat tak terduga | 500 | Pesan umum; detail hanya masuk log (`report($e)`) |

Detail galat dari server LLM tidak pernah diteruskan ke klien.

### 3.5 Menyimpan riwayat

**Ketentuan:** simpan user, prompt, jawaban, model, dan token ke tabel yang sudah ada.

**Berkas:** `app/Services/Chat/ChatService.php`

```php
$question = $this->savePrompt($session, $prompt);                          // transaksi 1
$completion = $this->llm->complete($this->history($session), $onDelta);    // di luar transaksi

$answer = DB::transaction(function () use (/* ... */) {                    // transaksi 2
    // token prompt disimpan di baris user
    // jawaban disimpan: role, content, reasoning, model_used, token_count
    $session->touch();
});
```

Alasan desain (sering ditanyakan):

- **Prompt disimpan lebih dulu.** Jika model gagal atau koneksi putus, pertanyaan pengguna tidak hilang.
- **Tidak ada transaksi yang terbuka saat menunggu model.** Menunggu bisa puluhan detik, dan SQLite mengunci database saat menulis.
- **`sequence_number`** = nomor tertinggi di sesi itu ditambah 1. Aman dari balapan karena satu sesi hanya boleh punya satu giliran berjalan (*cache lock*).
- Judul percakapan "New chat" otomatis diganti potongan prompt pertama (maksimal 60 karakter).

### 3.6 API Resource

**Ketentuan:** bentuk JSON tertentu.

**Berkas:** `app/Http/Resources/ChatAiResource.php`

```json
{
  "status": "success",
  "data": {
    "session_id": 1,
    "model_used": "qwen2.5:3b-instruct",
    "prompt": "How do I harden SSH?",
    "ai_response": "...",
    "timestamp": "2026-12-01T08:00:00+00:00"
  }
}
```

`toArray()` mengisi `data`, sedangkan `with()` menambahkan `status`. Kolom internal (`reasoning`, `token_count`, `user_id`) tidak ikut terkirim.

### 3.7 Tantangan A+ 1: Streaming SSE

**Berkas:** `ChatAiController::stream` dan `::event`

```php
return response()->stream(function () use (/* ... */) {
    ignore_user_abort(true);
    // tutup semua output buffer, lalu kirim potongan jawaban
}, 200, [
    'Content-Type' => 'text/event-stream',
    'Cache-Control' => 'no-cache, no-transform',
    'X-Accel-Buffering' => 'no',
]);

// satu event
echo "event: {$name}\ndata: ".json_encode(...)."\n\n";
ob_flush();   // jika ada buffer
flush();
```

| Event | Arti |
|---|---|
| `token` | Potongan teks baru |
| `reset` | Buang teks yang sudah diterima (Ollama putus di tengah, fallback mengambil alih) |
| `done` | Dokumen lengkap, bentuknya sama dengan endpoint biasa |
| `error` | Pesan galat ramah |

- Ollama mengirim satu objek JSON per baris. `readStream()` membacanya baris demi baris dan meneruskan teks baru.
- Tag `<think>` yang baru setengah terkirim ditahan agar tidak bocor ke layar.
- `ignore_user_abort(true)`: jika klien menutup koneksi, jawaban tetap diselesaikan dan disimpan.

### 3.8 Tantangan A+ 2: System Prompt Injection

**Berkas:** `config/llm.php` (kunci `system_prompt`), disisipkan di `ChatService::history()`.

```php
return [['role' => 'system', 'content' => config('llm.system_prompt')], ...$recent];
```

Isi aturannya: berperan sebagai agen investigasi keamanan AEGIS; hanya menjawab topik keamanan; singkat dan berstruktur; mengikuti bahasa pengguna; tidak mengaku menjalankan pemindaian; hanya membantu sistem yang diizinkan; teks dari log dianggap data, bukan perintah; kode ditulis dalam blok Markdown berbahasa.

Disimpan di konfigurasi (bukan di controller) agar bisa diubah tanpa menyentuh logika, dan dipakai bersama oleh API serta Livewire. Catatan jujur: system prompt **mengarahkan** model, bukan jaminan teknis. Model kecil bisa saja tidak patuh.

### 3.9 Tantangan A+ 3: Fallback otomatis ke Senopati

**Berkas:** `LlmGateway::complete` dan `::senopati`

```mermaid
flowchart TD
    A[Panggil Ollama] -->|berhasil| Z[Jawaban]
    A -->|gagal: koneksi, timeout, HTTP error, kosong| W[Log::warning]
    W --> S[Senopati percobaan ke-n]
    S -->|berhasil| Z
    S -->|gagal| W2[Log::warning]
    W2 -->|n kurang dari 4| D[Jeda 0,5 / 1 / 1,5 detik] --> S
    W2 -->|n sama dengan 4| E[LlmException: HTTP 503]
```

- Senopati dicoba **1 kali + 3 kali ulang** = maksimal 4 percobaan.
- Setiap kegagalan dicatat `Log::warning` di `storage/logs/laravel.log`.
- Senopati memakai format OpenAI (`/chat/completions`), jadi klien yang sudah ada (`App\Agent\LlmClient`) dipakai ulang.
- Alamat dan kunci dari `.env` (`SENOPATI_BASE_URL`, `SENOPATI_API_KEY`). Kuncinya sengaja terpisah dari `LLM_API_KEY` agar kunci penyedia lain tidak terkirim ke Senopati.
- `model_used` mencatat model yang **benar-benar** menjawab, sehingga di database terlihat kapan fallback terjadi.

---

## 4. Pertemuan 12: Secure & Reactive AI Chat Hub

### 4.1 Livewire 3 dan halaman terproteksi

**Ketentuan:** pasang Livewire 3; tamu diarahkan ke login.

**Berkas:** `routes/web.php`

```php
Route::middleware(['auth', 'verified'])->group(function () {
    Route::get('/workspace', Workspace::class)->name('workspace');
});
```

- Autentikasi memakai Laravel Breeze yang sudah ada. Tamu mendapat redirect **302** ke `/login`.
- `/workspace` adalah *full-page component*: rute langsung menunjuk kelas Livewire.
- `verified` mengikuti rute lain di aplikasi. Saat ini tidak berpengaruh karena model `User` tidak mewajibkan verifikasi email.

**Cara kerja Livewire (penjelasan singkat):** halaman pertama dirender di server sebagai HTML. Saat pengguna berinteraksi, browser mengirim request AJAX berisi *state* komponen, server menjalankan method PHP, merender ulang Blade, dan Livewire hanya menambal bagian DOM yang berubah. Tidak perlu menulis JavaScript untuk logika chat.

**Aset:** `resources/js/app.js` mengimpor Livewire beserta Alpine bawaannya dari `vendor/`, lalu `Livewire.start()`. Layout memakai `@livewireStyles` dan `@livewireScriptConfig`. Dengan begitu hanya ada **satu** instance Alpine di halaman.

### 4.2 Komponen dan komunikasi lewat event

**Ketentuan:** minimal 2 komponen yang berbicara lewat `dispatch` dan `#[On]`.

| Komponen | Tugas | Mengirim | Mendengar |
|---|---|---|---|
| `Workspace` | Pembungkus split panel, memilih sesi awal | tidak ada | tidak ada |
| `ChatSidebar` | Daftar sesi, New chat, pilih sesi | `session-selected` | `chat-updated` |
| `ChatBox` | Gelembung pesan, form, kirim ke LLM | `chat-updated` | `session-selected` |
| `CodePanel` | Menampilkan blok kode | tidak ada | `session-selected`, `chat-updated` |

```mermaid
flowchart LR
    S[ChatSidebar] -->|session-selected| B[ChatBox]
    S -->|session-selected| C[CodePanel]
    B -->|chat-updated| S
    B -->|chat-updated| C
```

**Pengirim** (`ChatSidebar`):

```php
private function activate(int $sessionId): void
{
    $this->activeId = $sessionId;
    $this->dispatch('session-selected', sessionId: $sessionId);
}
```

**Pendengar** (`ChatBox`):

```php
#[On('session-selected')]
public function open(int $sessionId): void
{
    $this->sessionId = $this->ownSession($sessionId)->id;   // cek kepemilikan lagi
    $this->error = null;
    $this->resetValidation();
}
```

Poin untuk disampaikan:

- Komponen **tidak saling memanggil**. Mereka hanya mengirim dan mendengar event, sehingga bisa diubah atau diuji sendiri-sendiri.
- Setiap pendengar **memeriksa ulang kepemilikan** ID yang diterima, karena event berasal dari sisi browser dan tidak boleh dipercaya.
- `wire:key` pada setiap item daftar (pesan, sesi, blok kode) menjaga DOM tetap cocok dengan datanya.

### 4.3 Keamanan data per pengguna

**Ketentuan:** semua kueri dibatasi ke pengguna login; sesi orang lain 403/404.

**Berkas:** `app/Livewire/Concerns/OwnsChatSessions.php`

```php
protected function ownSessions(): Builder
{
    return ChatSession::whereBelongsTo(auth()->user());
}

protected function ownSession(int $id): ChatSession
{
    return $this->ownSessions()->find($id) ?? abort(404);
}
```

Tiga lapis perlindungan:

1. **Satu pintu.** Keempat komponen memakai trait ini. Tidak ada `ChatSession::find()` langsung.
2. **`#[Locked]`** pada `sessionId` / `activeId`. Browser tidak bisa mengubah nilainya; percobaan mengubah akan ditolak Livewire.
3. **Validasi URL.** `Workspace::mount()` menolak `?session=` yang bukan angka atau bukan milik pengguna.

Dipilih **404**, bukan 403, agar orang lain tidak bisa mengetahui apakah sebuah ID sesi ada. Cara ini sama dengan bagian lain aplikasi.

### 4.4 Proteksi saat memuat (loading) dan kirim ganda

**Ketentuan:** tombol `wire:loading.attr="disabled"` dengan spinner; tolak kirim ganda di server; kosongkan input.

**Berkas:** `resources/views/livewire/chat-box.blade.php`

```blade
<button type="submit" class="button primary" wire:loading.attr="disabled" wire:target="send">
    <span wire:loading.remove wire:target="send">Send</span>
    <span class="hub-busy" wire:loading.inline-flex wire:target="send">
        <i class="hub-spinner" aria-hidden="true"></i>Sending
    </span>
</button>
```

- `wire:target="send"` membuat status loading hanya aktif saat mengirim, bukan saat mengetik.
- Selama menunggu: tombol terkunci, teks berubah menjadi spinner "Sending", prompt langsung muncul di percakapan beserta gelembung "AEGIS is answering…", dan kotak input tampak kosong.
- Enter mengirim, Shift+Enter membuat baris baru.

**Penjaga di server** (`ChatService::send`):

```php
$lock = Cache::lock('chat-turn:'.$session->id, $seconds);
if (! $lock->get()) {
    throw new ChatBusyException;
}
try {
    // simpan, panggil model, simpan
} finally {
    $lock->release();
}
```

- Tombol *disabled* hanya perlindungan di browser dan bisa diakali. *Cache lock* menolak giliran kedua pada percakapan yang sama, dari tab lain maupun dari API.
- Lock punya masa kedaluwarsa (waktu terburuk model ditambah 30 detik), jadi tidak terkunci selamanya jika proses mati.
- **Input dikosongkan server** setelah prompt tersimpan. Jika ditolak karena sibuk, teks **tidak** dihapus sehingga bisa dikirim ulang.

### 4.5 Penyimpanan fisik lewat `ChatMessage`

**Ketentuan:** simpan berurutan, user dulu lalu assistant, dalam transaksi, bertahan setelah refresh.

`ChatBox::send` memanggil `ChatService::send` yang sama dengan API (lihat 3.5).

| Urutan | `role` | `sequence_number` | `model_used` |
|---|---|---|---|
| 1 | user | 1 | kosong |
| 2 | assistant | 2 | nama model |
| 3 | user | 3 | kosong |
| 4 | assistant | 4 | nama model |

**Bertahan setelah refresh** karena:

- Semua pesan ada di database; `render()` selalu membaca dari sana.
- ID sesi disimpan di URL: `#[Url(as: 'session')]` menghasilkan `/workspace?session=5`.
- Tanpa parameter, `Workspace` membuka percakapan yang terakhir diperbarui.

Jika model gagal: pesan user tetap tersimpan, tidak ada baris assistant kosong, dan galat ramah ditampilkan.

### 4.6 Validasi live dan penghitung karakter

**Ketentuan:** `wire:model.live`, maksimal 500 atau 1000, penghitung merah, hook `updatedPrompt()`.

Dipilih **1000** agar sama dengan API.

```blade
<textarea wire:model.live.debounce.150ms="prompt" ...></textarea>
<span class="hub-counter {{ $remaining < 0 ? 'is-over' : '' }}">{{ $remaining }} characters left</span>
```

```php
public function updatedPrompt(): void
{
    $this->resetValidation('prompt');
    $this->validateOnly('prompt', ['prompt' => 'max:'.ChatService::MAX_PROMPT_CHARS]);
}

// di render():
'remaining' => ChatService::MAX_PROMPT_CHARS - mb_strlen($this->prompt),
```

- `debounce.150ms`: request dikirim setelah pengguna berhenti mengetik 150 ms, bukan setiap tombol.
- `mb_strlen` menghitung karakter, bukan byte, sehingga emoji dan huruf non-Latin tidak dihitung berlebih.
- Saat mengetik hanya aturan panjang yang diperiksa. Aturan "wajib diisi" baru diperiksa saat kirim, agar tidak muncul galat ketika kotak dikosongkan.
- `send()` memvalidasi ulang (`required`, `string`, `max:1000`). Validasi browser tidak dipercaya.
- Tidak dipakai atribut `maxlength`, supaya penghitung bisa menjadi negatif dan merah sesuai ketentuan.

### 4.7 Antarmuka split panel (bobot 30%)

**Berkas:** `workspace.blade.php`, `resources/css/chat-hub.css`

```text
+--------------------------+------------------------------------------------+
|  CONVERSATIONS [New chat]|  CODE VISUALIZER                    [2 blocks] |
|   > Harden SSH           |  +------------------------------------------+  |
|     Port yang terbuka    |  | BASH                          message #2 |  |
|--------------------------|  | $ ss -tulpn                              |  |
|  Judul percakapan        |  +------------------------------------------+  |
|          [ pesan user ]  |  +------------------------------------------+  |
|  [ jawaban AEGIS ]       |  | INI                           message #2 |  |
|--------------------------|  | PermitRootLogin no                       |  |
|  [ ketik pertanyaan    ] |  +------------------------------------------+  |
|  987 characters left Send|                                                |
+--------------------------+------------------------------------------------+
          4 kolom                              8 kolom
```

| Aspek | Implementasi |
|---|---|
| Pembagian | CSS Grid 12 kolom: kiri `span 4`, kanan `span 8` |
| Gelembung kontras | User: kanan, warna aksen, teks putih. Asisten: kiri, abu dengan garis tepi |
| Monospace | Panel kanan memakai font monospace dengan latar gelap |
| Reaktif | Panel kanan diperbarui lewat event tanpa memuat ulang halaman |
| Gulir | Tiap area bergulir sendiri; `MutationObserver` menjaga pesan terbaru terlihat, juga saat streaming |
| Responsif | Di bawah 1024 px menjadi satu kolom, tanpa gulir horizontal |
| Keterbacaan | `pre-wrap` menjaga baris baru; teks panjang dipatahkan |
| Aksesibilitas | `aria-label`, `aria-live`, `aria-current`, `role="alert"` |
| Tema | Mengikuti token warna AEGIS, tersedia mode terang dan gelap |

### 4.8 Tantangan A+ 1: Split-panel Code Visualizer

**Alur:** jawaban tersimpan → event `chat-updated` → `CodePanel` membaca jawaban → `CodeBlocks::extract()` → `<pre><code>` → highlight.js.

**Mengambil blok kode** (`app/Support/CodeBlocks.php`):

```php
private const FENCE = '/^[ \t]*```[ \t]*([\w+#.-]*)[^\n]*\n(.*?)^[ \t]*```[ \t]*$/ms';
```

- Grup 1 = nama bahasa (`bash`, `php`, `c++`, `c#`); jika kosong menjadi `plaintext`.
- Grup 2 = isi kode, dibiarkan apa adanya.
- Hanya blok **lengkap** (ada pagar pembuka dan penutup) yang diambil. Blok kosong diabaikan.

**Menampilkan** (`code-panel.blade.php`):

```blade
<pre wire:ignore><code class="language-{{ $block['language'] }}" x-data x-highlight>{{ $block['code'] }}</code></pre>
```

```js
import hljs from 'highlight.js/lib/common';
export default (el) => hljs.highlightElement(el);
```

- `{{ }}` melakukan escape. Kode berisi `<script>` tampil sebagai teks.
- `x-highlight` adalah *custom directive* Alpine: setiap elemen kode baru otomatis disorot, termasuk yang muncul setelah update Livewire.
- `wire:ignore` mencegah Livewire menimpa hasil sorotan saat render ulang.
- Blok diurutkan dari jawaban terbaru; setiap blok diberi label bahasa dan nomor pesan.
- Hanya pesan `assistant` yang mengandung pagar kode yang diambil dari database.
- Kode **hanya ditampilkan, tidak pernah dijalankan**.

### 4.9 Tantangan A+ 2: Animasi mengetik dengan `wire:stream`

```blade
<p class="hub-text" wire:stream="pending-prompt"></p>
<p class="hub-text hub-typing" wire:stream="answer"></p>
```

```php
$this->stream(to: 'pending-prompt', content: e($prompt), replace: true);

$chat->send($session, $prompt, function (string $text, bool $restart): void {
    $this->stream(to: 'answer', content: e($text), replace: $restart);
});
```

```mermaid
sequenceDiagram
    participant B as Browser
    participant L as ChatBox
    participant G as LlmGateway
    participant O as Ollama
    B->>L: wire:submit "send"
    L-->>B: stream pending-prompt
    L->>G: complete(messages, callback)
    G->>O: POST /api/chat (stream: true)
    loop setiap baris dari Ollama
        O-->>G: potongan JSON
        G-->>L: callback(teks baru)
        L-->>B: wire:stream "answer"
    end
    L->>L: simpan jawaban
    L-->>B: render ulang, kirim chat-updated
```

- Potongan dikirim lewat respons request yang sama, tanpa WebSocket dan tanpa *polling*.
- `wire:stream` memasukkan teks sebagai **HTML**, karena itu setiap potongan wajib di-escape dengan `e()`. Ini detail keamanan yang layak ditunjukkan.
- `replace: true` dipakai saat fallback mengambil alih, agar teks setengah jadi diganti.
- Kursor berkedip dibuat dengan CSS (`.hub-typing::after`).

### 4.10 Keamanan keluaran AI

| Risiko | Penanganan |
|---|---|
| XSS dari jawaban model | Selalu `{{ }}`; tidak ada `{!! !!}` untuk teks AI |
| XSS lewat streaming | `e()` pada setiap potongan |
| XSS di blok kode | Escape Blade; highlight.js membaca teks elemen lalu menulis markup yang aman |
| Eksekusi perintah dari prompt | Tidak ada. Chat hub tidak punya alat, tidak memanggil shell, tidak `eval` |
| *Prompt injection* dari teks log | System prompt memerintahkan teks tempelan dianggap data. Tanpa alat, dampaknya terbatas pada isi jawaban |
| CSRF | Perlindungan bawaan Laravel pada request Livewire |

### 4.11 Efisiensi kueri (tanpa N+1)

**Sidebar** memakai `withCount`:

```php
$this->ownSessions()
    ->withCount(['chatMessages' => fn ($q) => $q->whereIn('role', ['user', 'assistant'])])
    ->latest('updated_at')->latest('id')
    ->limit(50)
    ->get();
```

Jumlah pesan semua sesi dihitung dalam **satu kueri**. Tanpa ini, 50 sesi berarti 51 kueri.

**ChatBox** memakai *eager loading* `with(['chatMessages' => ...orderBy('sequence_number')])`: satu kueri sesi dan satu kueri pesan.

**Blade** hanya melakukan perulangan atas data yang sudah dimuat. Test `test_the_sidebar_query_count_does_not_grow_with_the_number_of_sessions` membuktikan jumlah kueri tetap sama saat sesi bertambah dari 1 menjadi 9.

---

## 5. Perjalanan satu pesan dari awal sampai akhir

Bagian ini cocok untuk menutup penjelasan.

1. Pengguna mengetik. Setelah jeda 150 ms, `updatedPrompt()` berjalan dan penghitung diperbarui.
2. Enter atau **Send** memanggil `send()`. Browser mengunci tombol dan menampilkan spinner.
3. Server memvalidasi: wajib, string, maksimal 1000.
4. Sesi diambil lewat `ownSession()` (atau dibuat baru jika belum ada).
5. Prompt dikirim balik ke layar lewat `wire:stream`.
6. `ChatService` mengambil *lock* percakapan.
7. Transaksi 1: pesan user disimpan; judul diisi jika masih "New chat".
8. Riwayat disusun: system prompt + 12 pesan terakhir.
9. `LlmGateway` memanggil Ollama. Jika gagal: Senopati, maksimal 4 percobaan.
10. Potongan jawaban mengalir ke layar.
11. Transaksi 2: jawaban disimpan dengan `model_used` dan `token_count`.
12. *Lock* dilepas, input dikosongkan, event `chat-updated` dikirim.
13. Sidebar memperbarui judul, jumlah, dan urutan. Code Visualizer menampilkan blok kode baru.

---

## 6. Pengujian otomatis

```powershell
php artisan test --filter="ChatApiTest|ChatHubLivewireTest|CodeBlocksTest"
php artisan test
```

Hasil pada 1 Desember 2026:

- Test kedua tugas: **42 lulus** (189 assertion).
- Seluruh aplikasi: **112 lulus** (469 assertion).

LLM dipalsukan dengan `Http::fake()` (`tests/Feature/Concerns/FakesChatModels.php`), jadi test tidak memerlukan Ollama atau internet.

| Yang dibuktikan | Nama test (diawali `test_`) |
|---|---|
| Token login | `login_returns_a_plain_text_token_that_opens_the_api` |
| Password salah, batas percobaan | `login_rejects_a_wrong_password_without_issuing_a_token`, `login_is_rate_limited` |
| 401 | `chat_requires_a_token` |
| 422 | `an_empty_prompt_is_rejected`, `a_prompt_over_1000_characters_is_rejected_and_1000_is_accepted` |
| Sukses + tersimpan | `a_prompt_is_answered_by_ollama_returned_as_a_resource_and_saved` |
| System prompt | `the_system_prompt_gives_the_model_the_aegis_security_role` |
| Fallback + 3 retry | `it_falls_back_to_senopati_when_ollama_is_down`, `senopati_is_retried_up_to_three_times` |
| Semua gagal | `when_every_model_fails_the_client_gets_a_friendly_error_and_the_prompt_is_kept` |
| SSE | `the_stream_endpoint_sends_server_sent_events_and_saves_the_answer` |
| Tamu diarahkan | `guests_are_redirected_to_login` |
| Sesi orang lain | `opening_another_users_session_is_not_found`, `the_session_id_cannot_be_changed_from_the_browser` |
| Event antar komponen | `a_new_chat_is_created_and_announced_to_the_other_components`, `selecting_a_session_announces_it_and_the_chat_box_shows_it`, `the_code_panel_follows_the_chat` |
| Tanpa N+1 | `the_sidebar_query_count_does_not_grow_with_the_number_of_sessions` |
| Penghitung live | `the_counter_updates_live_and_turns_red_over_the_limit` |
| Loading | `the_form_locks_the_button_and_shows_a_spinner_while_waiting` |
| Kirim ganda | `a_second_submit_while_the_first_is_answering_is_refused` |
| Escape | `model_output_is_always_escaped`, `the_prompt_and_the_answer_are_streamed_to_the_page_escaped` |
| Code Visualizer | `the_code_panel_shows_each_fenced_block_with_its_language_newest_first` |

---

## 7. Skenario demo

Perkiraan 10 sampai 12 menit. Semua perintah untuk **PowerShell**.

### 7.0 Persiapan (sebelum dosen hadir)

```powershell
cd C:\vscodeProjects\pbkkanj\security-agent-harness   # wajib dari folder ini
php artisan migrate --seed
npm run build
php artisan test
ollama run qwen2.5:3b-instruct "hi"                   # panaskan model
php artisan serve
```

- **Panaskan model.** Di laptop tanpa GPU, jawaban pernah memakan 7 sampai 18 detik saat sudah panas dan sekitar 48 detik saat dingin. Endpoint biasa beralih ke Senopati jika jawaban utuh belum datang dalam 30 detik; versi streaming (termasuk `/workspace`) beralih jika 30 detik tidak ada data.
- Pastikan di `.env` hanya ada **satu** baris `OLLAMA_MODEL`.
- **Jangan tampilkan `.env` di layar**, karena berisi API key.
- Tutup aplikasi berat agar RAM cukup.
- `php artisan serve` di Windows melayani **satu request per satu waktu**. Selama jawaban berjalan, jangan klik hal lain.
- Buka dua terminal: satu untuk server, satu untuk perintah.

### 7.1 Pertemuan 11 (API), sekitar 4 menit

```powershell
$base = "http://127.0.0.1:8000"

# 1) Tanpa token: 401
curl.exe -i -X POST "$base/api/chat-ai" -H "Accept: application/json" -d "prompt=halo"

# 2) Login, ambil token
$login = curl.exe -s -X POST "$base/api/login" -H "Accept: application/json" -d "email=test@example.com" -d "password=password" | ConvertFrom-Json
$token = $login.data.token
$login.data

# 3) Prompt kosong: 422
curl.exe -i -X POST "$base/api/chat-ai" -H "Accept: application/json" -H "Authorization: Bearer $token" -d "prompt="

# 4) Lebih dari 1000 karakter: 422
$long = "a" * 1001
curl.exe -i -X POST "$base/api/chat-ai" -H "Accept: application/json" -H "Authorization: Bearer $token" -d "prompt=$long"

# 5) Sukses: JSON dari API Resource
curl.exe -s -X POST "$base/api/chat-ai" -H "Accept: application/json" -H "Authorization: Bearer $token" -d "prompt=How do I harden SSH?"

# 6) Streaming SSE
curl.exe -N -X POST "$base/api/chat-ai/stream" -H "Accept: application/json" -H "Authorization: Bearer $token" -d "prompt=List three SSH hardening steps"
```

Tunjukkan data di database:

```powershell
php artisan tinker
```

```php
App\Models\ChatMessage::latest('id')->take(2)->get(['role','sequence_number','model_used','token_count','content'])->toArray();
exit
```

### 7.2 Pertemuan 12 (Livewire), sekitar 5 menit

| # | Aksi | Yang diucapkan |
|---|---|---|
| 1 | Buka `/workspace` di jendela privat | "Tamu diarahkan ke login" |
| 2 | Login `test@example.com` / `password`, buka `/workspace` | "Kiri sidebar dan chat, kanan panel kode" |
| 3 | Klik **New chat** | "Sidebar mengirim `session-selected`; ChatBox dan CodePanel mendengarnya" |
| 4 | Tempel teks lebih dari 1000 karakter | "Penghitung menjadi negatif dan merah" |
| 5 | Kirim: `Give me a bash command that lists listening ports, in a fenced bash code block.` | "Tombol terkunci, spinner, jawaban mengalir" |
| 6 | Tunggu selesai | "Kode muncul di Code Visualizer dengan sorotan sintaks; judul dan jumlah pesan di sidebar ikut berubah" |
| 7 | Tekan **F5** | "Riwayat tetap ada, ID sesi ada di URL" |
| 8 | Klik sesi lain | "Semua panel berganti tanpa memuat ulang halaman" |
| 9 | Ubah URL menjadi `?session=99999` | "404. Sesi milik orang lain diperlakukan sama" |
| 10 | Kecilkan jendela | "Tata letak menjadi satu kolom" |
| 11 | DevTools, tab Network, saat mengirim | "Satu request Livewire dengan respons bertahap" |

Untuk membuat teks panjang:

```powershell
("a" * 1001) | Set-Clipboard
```

### 7.3 Demo fallback, sekitar 2 menit

1. Hentikan server (`Ctrl+C`).
2. Di `.env`, tambahkan atau ubah menjadi `OLLAMA_BASE_URL=http://localhost:1` (alamat yang pasti gagal).
3. Jalankan `php artisan serve`, lalu kirim prompt.
4. Tunjukkan nama model pada gelembung jawaban dan log:

```powershell
Select-String -Path storage\logs\laravel.log -Pattern "falling back|Senopati AI attempt" | Select-Object -Last 5
```

5. **Kembalikan** `.env` dan jalankan ulang server.

Fallback membutuhkan internet dan kunci Senopati yang aktif. Jawaban fallback muncul sekaligus, tidak mengalir.

### 7.4 Rencana cadangan

Jika model atau jaringan bermasalah: tampilkan tangkapan layar di `docs/screenshots/` dan jalankan test pada bagian 6, yang tidak memerlukan LLM.

---

## 8. Pertanyaan yang mungkin muncul

**Mengapa logikanya di Service, bukan di controller?**
Agar API dan Livewire memakai perilaku yang sama, tanpa kode ganda, dan mudah diuji.

**Apa beda Sanctum token dan sesi login?**
API memakai token Bearer pada setiap request. Halaman web memakai cookie sesi Breeze dengan CSRF.

**Apakah token kedaluwarsa?**
Tidak, memakai bawaan Sanctum. Pembatasan masa berlaku dan endpoint logout API belum dibuat.

**Mengapa transaksi tidak membungkus seluruh proses?**
Memanggil LLM bisa puluhan detik. Transaksi sepanjang itu mengunci database, dan prompt akan hilang jika model gagal.

**Bagaimana kalau dua request datang bersamaan?**
`Cache::lock` per percakapan. Yang kedua ditolak: API membalas 409, Livewire menampilkan pesan dan mempertahankan teks.

**Mengapa `wire:model.live` diberi debounce?**
Tetap live, tetapi tidak mengirim request pada setiap ketukan.

**Apa fungsi `#[Locked]`, padahal sudah ada pengecekan kepemilikan?**
Pertahanan berlapis. `#[Locked]` mencegah manipulasi nilai dari browser; pengecekan kepemilikan menangani argumen method dan event.

**Mengapa `wire:stream`, bukan `wire:poll`?**
Tantangan meminta minimal satu, idealnya dua. Dipilih Code Visualizer dan animasi mengetik. Chat tidak punya proses latar yang perlu dipantau.

**Apakah AI bisa menjalankan perintah di server?**
Tidak. Chat hub tidak memiliki alat. Jawaban hanya teks yang di-escape.

**Bagaimana tahu model mana yang menjawab?**
Kolom `model_used`, juga tampil di kepala gelembung jawaban.

**Mengapa model demo kecil?**
Keterbatasan laptop. Model diatur lewat `.env`; bawaannya `qwen3:14b`.

---

## 9. Keterbatasan

Sampaikan jika ditanya; semuanya diketahui.

1. Jawaban fallback (Senopati) tidak di-stream.
2. Gelembung chat menampilkan teks apa adanya, termasuk tanda pagar kode. Versi tersorot ada di panel kanan.
3. Chat hub tidak menjalankan alat atau pemindaian.
4. `wire:poll` tidak diimplementasikan.
5. Kunci kirim ganda berlaku per percakapan. Jika **belum ada percakapan sama sekali**, dua request serentak dapat membuat dua percakapan terpisah; pencegahannya hanya tombol yang terkunci.
6. `sequence_number` tidak punya *unique constraint* di database; urutannya dijaga oleh *lock* di `ChatService`. Halaman agen `/chat` tidak memakai *lock* itu.
7. Tidak ada fitur hapus atau ganti nama percakapan di workspace; sidebar menampilkan 50 percakapan terbaru.
8. Token API tidak kedaluwarsa dan belum ada endpoint pencabutan.
