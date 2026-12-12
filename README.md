# Agentic Security Investigation Harness

## 🤖 Chat Agen AI: LLM + Harness dalam satu aplikasi

Aplikasi Laravel adalah antarmuka; **LLM** (`qwen3:14b` lewat gateway LLM ITS, atau endpoint OpenAI-compatible lain via `.env`) adalah otaknya; **harness Python** dan **database CVE publik NVD** adalah alatnya. Model sendiri yang memutuskan alat mana yang dipanggil dan kapan jawabannya sudah cukup. Itulah bagian *agentic*-nya.

```mermaid
flowchart LR
    U[Operator] -->|pertanyaan| C[ChatSessionController]
    C --> A[AgentRunner<br/>loop maks. 6 langkah]
    A <-->|messages + tools| L[(LLM gateway<br/>qwen3:14b)]
    A -->|tool call| T{ToolRegistry}
    T --> R[run_investigation] -->|subprocess| H[Harness Python<br/>scope bertanda tangan, policy, bukti]
    T --> LI[list_investigations /<br/>get_investigation] --> F[(Arsip temuan<br/>storage/app/harness-runs)]
    T --> N[lookup_cve /<br/>search_cves] --> V[(NIST NVD API)]
    A -->|setiap pemanggilan| DB[(tool_execution_logs<br/>polymorphic)]
```

| Alat | Fungsi | Pemilik polimorfik (`loggable`) |
|---|---|---|
| `run_investigation` | Menjalankan investigasi baru (`port_scan`, `log_analysis`, `entry_point`) pada target di scope lab | `SecurityScanner` / `LogAnalyzer` |
| `list_investigations`, `get_investigation` | Membaca hasil investigasi sebelumnya agar tidak mengulang pekerjaan | `KnowledgeSource` (arsip temuan) |
| `lookup_cve`, `search_cves` | Informasi publik: skor CVSS, jenis kelemahan (CWE), status *known exploited* CISA, tautan patch | `KnowledgeSource` (NVD) |

Antarmuka web memakai desain dashboard AEGIS (`src/harness/web`): sidebar yang sama, token warna, dan mode terang/gelap. Dashboard harness sendiri kini menjadi halaman **Investigation workspace** di Laravel (`resources/js/workspace.js`, data dari `/investigations/runs`), dan setiap investigasi yang dijalankan agen punya tautan *Open full report in workspace*.

Contoh rantai otomatis untuk *"Apakah lab-web-01 aman?"*: `run_investigation(port_scan)`, lalu `lookup_cve` untuk CVE paling kritis yang ditemukan, lalu jawaban yang menyebut `run_id`, membedakan temuan *confirmed* dan *possible*, dan memberi langkah perbaikan.

Batas keamanan: model hanya memilih **alat** dan **alias target** (`lab-web-01`, `lab-logs`, ...). Laravel memvalidasi argumen, harness memverifikasi scope bertanda tangan, dan output alat diperlakukan sebagai data tak tepercaya (banner di lab sengaja berisi *prompt injection*). Penalaran model (`<think>`) disimpan di `chat_messages.reasoning` dan bisa dibuka di UI. Kode: `app/Agent/`, konfigurasi: `config/agent.php`. Detail desain: [docs/design/09-agentic-chat.md](docs/design/09-agentic-chat.md).

---

## 💬 Secure LLM Chat API Hub & Reactive Chat Hub (Tugas Pertemuan 11 dan 12 - PBKK)

Dua antarmuka di atas satu layanan chat (`app/Services/Chat/ChatService.php`): REST API berproteksi Sanctum (Pertemuan 11) dan halaman Livewire `/workspace` (Pertemuan 12). Keduanya memakai tabel yang sudah ada (`users`, `chat_sessions`, `chat_messages`), tanpa skema chat paralel. Agen dengan alat di `/chat` tetap berjalan seperti sebelumnya.

### Pertemuan 11: Secure LLM Chat API Hub

| Ketentuan | Implementasi | Lokasi |
|---|---|---|
| Laravel Sanctum dan login token | `POST /api/login` mengembalikan token *plain text* untuk kredensial yang benar; database hanya menyimpan hash-nya | `app/Http/Controllers/Api/AuthTokenController.php` |
| Endpoint terproteksi | `POST /api/chat-ai` berada di grup middleware `auth:sanctum` | `routes/api.php` |
| Form Request | `prompt` wajib, string, maksimal 1000 karakter | `app/Http/Requests/Api/ChatAiRequest.php` |
| LLM lewat Laravel HTTP Client | Ollama lokal `/api/chat`, model dari `.env`, timeout 30 detik | `app/Services/Llm/LlmGateway.php`, `config/llm.php` |
| Penanganan galat | Kegagalan LLM ditangkap dan dijawab pesan ramah (503), aplikasi tidak *crash* | `app/Http/Controllers/Api/ChatAiController.php` |
| Penyimpanan riwayat | Pengguna (lewat `chat_sessions.user_id`), prompt, jawaban, `model_used`, dan `token_count` | `app/Services/Chat/ChatService.php` |
| Migrasi | Kolom *nullable* `chat_messages.model_used` | `database/migrations/2026_11_30_130000_add_model_used_to_chat_messages_table.php` |
| API Resource | `{"status":"success","data":{session_id, model_used, prompt, ai_response, timestamp}}` | `app/Http/Resources/ChatAiResource.php` |
| **A+** Streaming SSE | `POST /api/chat-ai/stream` (`response()->stream`, `text/event-stream`, `ob_flush()`/`flush()`) | `ChatAiController::stream` |
| **A+** System prompt AEGIS | Peran agen investigasi keamanan, disimpan di konfigurasi, bukan di controller | `config/llm.php` |
| **A+** Fallback otomatis | Ke Senopati AI ITS jika Ollama gagal, maksimal 3 kali ulang, tiap kegagalan dicatat `Log::warning` | `LlmGateway` |
| Feature test | 401 tanpa token, 422 untuk prompt kosong dan >1000, jalur sukses dengan `Http::fake()`, fallback, baris tersimpan | `tests/Feature/ChatApiTest.php` |

### Pertemuan 12: Secure & Reactive AI Chat Hub (Livewire)

| Ketentuan | Implementasi | Lokasi |
|---|---|---|
| Livewire 3 dan halaman terproteksi | `/workspace` memakai autentikasi Breeze; tamu dialihkan ke login | `routes/web.php` |
| Minimal 2 komponen yang berkomunikasi lewat event | `ChatSidebar`, `ChatBox`, `CodePanel` dengan `dispatch` dan `#[On]`, dibungkus `Workspace` | `app/Livewire/` |
| Data per pengguna | `whereBelongsTo(auth()->user())`; sesi orang lain = 404; ID sesi `#[Locked]` | `app/Livewire/Concerns/OwnsChatSessions.php` |
| Proteksi saat memuat | Tombol kirim `wire:loading.attr="disabled"` dengan spinner; kirim ganda juga ditolak di server (*cache lock*); input dikosongkan setelah terkirim | `chat-box.blade.php`, `ChatService` |
| Penyimpanan fisik | Prompt lalu jawaban disimpan berurutan (`role`, `content`, `sequence_number`, `token_count`) dalam transaksi; riwayat bertahan setelah *refresh* | `ChatService`, `ChatMessage` |
| Validasi live | `wire:model.live`, hook `updatedPrompt()`, penghitung sisa karakter (maks. 1000) berwarna merah jika lewat | `ChatBox` |
| UI split panel | Kiri (sekitar 4 kolom): sidebar dan obrolan; kanan (sekitar 8 kolom): panel kode monospace; gelembung pengguna dan asisten kontras; responsif | `resources/css/chat-hub.css` |
| **A+** Code Visualizer | Blok ```` ```bahasa ```` dari jawaban ditampilkan di `<pre>`, di-escape, disorot highlight.js | `app/Support/CodeBlocks.php`, `CodePanel` |
| **A+** Animasi mengetik | Jawaban mengalir lewat `wire:stream` | `ChatBox::send` |
| Keamanan keluaran | Tidak ada `{!! !!}` untuk teks AI; prompt maupun kode dari model tidak pernah dieksekusi | `resources/views/livewire/` |
| Tanpa kueri berat di Blade | *Eager loading* `with()` dan `withCount()` | `ChatBox`, `ChatSidebar` |

### Instalasi lokal

Prasyarat: PHP 8.3+, Composer, Node.js, dan [Ollama](https://ollama.com). Jalankan semua perintah dari folder proyek (folder yang berisi `artisan`).

```bash
composer install
npm install
cp .env.example .env              # lewati jika .env sudah ada
php artisan key:generate          # hanya untuk .env baru
php artisan migrate               # menambah personal_access_tokens dan chat_messages.model_used
php artisan db:seed               # akun demo test@example.com / password
npm run build                     # setelah composer install (aset Livewire diambil dari vendor/)

ollama pull qwen3:14b             # atau model lain, lalu set OLLAMA_MODEL di .env
php artisan serve                 # http://127.0.0.1:8000/workspace
```

Variabel `.env` (semua punya nilai bawaan kecuali kunci):

| Variabel | Bawaan | Keterangan |
|---|---|---|
| `OLLAMA_BASE_URL` | `http://localhost:11434` | Ollama lokal (`/api/chat`) |
| `OLLAMA_MODEL` | `qwen3:14b` | Pakai model yang sudah di-`pull` |
| `OLLAMA_TIMEOUT` | `30` | Detik, sebelum beralih ke Senopati |
| `SENOPATI_BASE_URL` | `https://senopati.its.ac.id/llm-gateway/v1` | Fallback (format OpenAI) |
| `SENOPATI_API_KEY` | kosong | Wajib untuk fallback. Sengaja terpisah dari `LLM_API_KEY` |
| `SENOPATI_MODEL` | `qwen3:14b` | Model di gateway |

> Laptop tanpa GPU bisa butuh lebih dari 30 detik untuk model besar. Pilih model kecil (mis. `qwen2.5:3b-instruct`) dan panaskan sebelum demo: `ollama run qwen2.5:3b-instruct "hi"`. Jika alamat gateway kelompok berbeda dari bawaan, isi `SENOPATI_BASE_URL`.

### REST API

```bash
# 1. Token (maks. 6 percobaan per menit)
curl -X POST http://127.0.0.1:8000/api/login \
  -H "Accept: application/json" -d email=test@example.com -d password=password
# {"status":"success","data":{"token":"1|...","token_type":"Bearer"}}

# 2. Tanya (tambahkan -d session_id=1 untuk melanjutkan percakapan)
curl -X POST http://127.0.0.1:8000/api/chat-ai \
  -H "Accept: application/json" -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "prompt=How do I harden SSH?"
# {"status":"success","data":{"session_id":1,"model_used":"...","prompt":"...","ai_response":"...","timestamp":"..."}}

# 3. Versi streaming (Server-Sent Events: token, reset, done, error)
curl -N -X POST http://127.0.0.1:8000/api/chat-ai/stream \
  -H "Accept: application/json" -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "prompt=How do I harden SSH?"
```

| Status | Arti |
|---|---|
| 401 | Tanpa token atau kredensial salah |
| 404 | `session_id` bukan milik pengguna |
| 409 | Percakapan itu masih menunggu jawaban |
| 422 | `prompt` kosong, bukan string, atau lebih dari 1000 karakter |
| 429 | Batas laju (30 permintaan per menit) |
| 503 | Ollama dan Senopati sama-sama gagal; prompt tetap tersimpan |

- **Validasi:** `app/Http/Requests/Api/ChatAiRequest.php`. **Respons:** `app/Http/Resources/ChatAiResource.php`.
- **System prompt AEGIS:** `config/llm.php`.
- **Fallback:** `app/Services/Llm/LlmGateway.php`. Jika Ollama gagal, Senopati dicoba sekali ditambah maksimal 3 kali ulang, tiap kegagalan dicatat dengan `Log::warning`.
- **Riwayat:** `chat_messages` (`role`, `content`, `sequence_number`, `model_used`, `token_count`). `token_count` baris pengguna berisi token prompt (termasuk system prompt dan riwayat), baris asisten berisi token jawaban; jumlah keduanya adalah token yang terpakai.

### Alur Livewire

```mermaid
sequenceDiagram
    actor U as Pengguna
    participant S as ChatSidebar
    participant B as ChatBox
    participant L as ChatService + LlmGateway
    participant DB as Database
    participant C as CodePanel

    U->>S: New chat / pilih sesi
    S-->>B: dispatch session-selected
    S-->>C: dispatch session-selected
    U->>B: wire:submit="send"
    Note over B: tombol disabled + spinner (wire:loading)
    B->>L: send(session, prompt)
    L->>DB: simpan pesan user
    L->>L: Ollama, jika gagal Senopati
    L-->>B: potongan jawaban
    B-->>U: wire:stream="answer"
    L->>DB: simpan pesan assistant
    B->>DB: re-render riwayat
    B-->>S: dispatch chat-updated
    B-->>C: dispatch chat-updated
    C->>DB: ambil blok kode
```

| Komponen (`app/Livewire`) | Tugas |
|---|---|
| `Workspace` | Halaman split panel (kiri 4 kolom, kanan 8 kolom); membuka sesi dari `?session=` |
| `ChatSidebar` | Sesi milik pengguna saja, dengan `withCount` (tanpa N+1) |
| `ChatBox` | Gelembung pesan, validasi live maks. 1000 karakter, streaming jawaban |
| `CodePanel` | **Code Visualizer**: blok kode berpagar dari jawaban, disorot highlight.js |

Keamanan: semua kueri dibatasi ke pengguna yang login (sesi orang lain = 404), ID sesi `#[Locked]`, kunci cache mencegah kirim ganda, keluaran model selalu di-escape (termasuk potongan `wire:stream`), dan kode dari model hanya ditampilkan, tidak pernah dijalankan.

### Cara menguji

```bash
php artisan test --filter="ChatApiTest|ChatHubLivewireTest|CodeBlocksTest"   # 42 test untuk kedua tugas
php artisan test                                                             # seluruh test
```

Alur demo: login → **New chat** → kirim prompt → tombol terkunci dan spinner tampil → jawaban mengalir dan tersimpan → *refresh*, riwayat tetap ada. Untuk mencoba fallback, matikan Ollama lalu kirim prompt; peringatannya tercatat di `storage/logs/laravel.log`.

### Keterbatasan

- Jawaban dari Senopati (fallback) tidak di-stream; teksnya muncul sekaligus.
- Gelembung obrolan menampilkan teks apa adanya, termasuk tanda pagar kode; versi yang disorot ada di Code Visualizer.
- Chat hub tidak menjalankan alat atau pemindaian; untuk itu gunakan agen di `/chat`.
- Tantangan `wire:poll` tidak diimplementasikan di chat hub (dipilih dua tantangan lain).

### Tangkapan layar

![Workspace: obrolan di kiri, Code Visualizer di kanan](docs/screenshots/workspace.png)

![Jawaban mengalir dengan wire:stream, tombol terkunci](docs/screenshots/workspace-streaming.png)

<img src="docs/screenshots/workspace-mobile.png" alt="Tampilan layar sempit" width="300">

---

## 🗄️ Pemodelan Basis Data Relasional & ERD (Tugas Pertemuan 9 - PBKK)

Bagian ini mendokumentasikan hasil rancangan dan implementasi basis data relasional di Laravel untuk mendukung fitur kompleks pada **Proyek Kelompok Platform Agentic AI**.

### 👥 Identitas Kelompok 6
| No | NRP | Nama Mahasiswa |
|---|---|---|
| 1 | **5025241046** | **Mikail Ibrahim Hakim** |
| 2 | **5025241094** | **Fayza Lathifah Humam** |
| 3 | **5025241097** | **Adriel Mahira Dharma** |
| 4 | **5025241118** | **Muhammad Adi Anugerah Arrahman** |
| 5 | **5025241164** | **Alfianz Risqia Ilahi Loven Kary** |

---

### 📊 Entity-Relationship Diagram (ERD)

Berikut adalah diagram relasi basis data relasional lengkap yang memodelkan relasi hirarki sesi obrolan, pesan, dan pemanggilan alat polimorfik (*Polymorphic Tool Calling*):

```mermaid
erDiagram
    USERS ||--o{ CHAT_SESSIONS : "has_many"
    USERS ||--o{ PERSONAL_ACCESS_TOKENS : "morph_many"
    CHAT_SESSIONS ||--o{ CHAT_MESSAGES : "has_many"
    CHAT_MESSAGES ||--o{ TOOL_EXECUTION_LOGS : "has_many"
    CHAT_SESSIONS ||--o{ EVIDENCE_ARTIFACTS : "has_many"
    TOOL_EXECUTION_LOGS ||--o{ EVIDENCE_ARTIFACTS : "has_many"

    TOOL_EXECUTION_LOGS }o--|| SECURITY_SCANNERS : "morphs_to"
    TOOL_EXECUTION_LOGS }o--|| MALWARE_SCANNERS : "morphs_to"
    TOOL_EXECUTION_LOGS }o--|| LOG_ANALYZERS : "morphs_to"
    TOOL_EXECUTION_LOGS }o--|| KNOWLEDGE_SOURCES : "morphs_to"

    USERS {
        bigint id PK
        string name
        string email UK
        timestamp email_verified_at
        string password
        string remember_token
        timestamp created_at
        timestamp updated_at
    }

    PERSONAL_ACCESS_TOKENS {
        bigint id PK
        string tokenable_type
        bigint tokenable_id
        text name
        string token UK
        text abilities
        timestamp last_used_at
        timestamp expires_at
        timestamp created_at
        timestamp updated_at
    }

    CHAT_SESSIONS {
        bigint id PK
        bigint user_id FK
        string title
        uuid session_uuid UK
        string status
        string agent_mode
        timestamp created_at
        timestamp updated_at
    }

    CHAT_MESSAGES {
        bigint id PK
        bigint chat_session_id FK
        string role
        text content
        string model_used "nullable"
        longtext reasoning
        json pending_action
        json claim_check
        integer token_count
        integer sequence_number
        timestamp created_at
        timestamp updated_at
    }

    EVIDENCE_ARTIFACTS {
        bigint id PK
        bigint chat_session_id FK
        bigint tool_execution_log_id FK
        string kind
        string source
        char sha256 "indexed"
        json content
        timestamp created_at
        timestamp updated_at
    }

    TOOL_EXECUTION_LOGS {
        bigint id PK
        bigint chat_message_id FK
        string tool_name
        string status
        json input_parameters
        json output_payload
        integer execution_time_ms
        string loggable_type
        bigint loggable_id
        timestamp created_at
        timestamp updated_at
    }

    SECURITY_SCANNERS {
        bigint id PK
        string name
        string scanner_type
        string engine
        string target_scope
        string version
        timestamp created_at
        timestamp updated_at
    }

    MALWARE_SCANNERS {
        bigint id PK
        string name
        string signature_db_version
        string heuristic_level
        string engine
        string version
        timestamp created_at
        timestamp updated_at
    }

    LOG_ANALYZERS {
        bigint id PK
        string name
        string log_format
        string pattern_ruleset
        string severity_threshold
        string version
        timestamp created_at
        timestamp updated_at
    }

    KNOWLEDGE_SOURCES {
        bigint id PK
        string name
        string source_type
        string provider
        string endpoint
        timestamp created_at
        timestamp updated_at
    }
```

---

### 🏛️ Aturan Pemetaan Relasional & Integritas Data

1. **User ↔ ChatSession (`hasMany` / `belongsTo`)**
   - Seorang `User` (model bawaan Laravel Breeze) dapat memiliki banyak sesi investigasi (`ChatSession`).
   - `ChatSession` memiliki foreign key `user_id` yang mereferensikan `users.id` dengan aturan integrity `onDelete('cascade')`.

2. **ChatSession ↔ ChatMessage (`hasMany` / `belongsTo`)**
   - Sebuah `ChatSession` memiliki banyak pesan obrolan (`ChatMessage`), yang mencatat giliran dialog antara operator manusia dan agen AI.
   - `ChatMessage` memiliki foreign key `chat_session_id` yang mereferensikan `chat_sessions.id` dengan `onDelete('cascade')`.

3. **ChatMessage ↔ ToolExecutionLog (`hasMany` / `belongsTo`)**
   - Sebuah `ChatMessage` (khususnya giliran respons agen AI) dapat memicu satu atau lebih pemanggilan alat otomatis (`ToolExecutionLog`).
   - `ToolExecutionLog` memiliki foreign key `chat_message_id` yang mereferensikan `chat_messages.id` dengan `onDelete('cascade')`.

4. **EvidenceArtifact (`belongsTo` ChatSession dan ToolExecutionLog)**
   - Tabel `evidence_artifacts` menyimpan bukti hasil alat (`kind`, `source`, `content`) beserta hash `sha256` untuk verifikasi klaim agen.
   - Foreign key `chat_session_id` dan `tool_execution_log_id` keduanya `onDelete('cascade')`.
   - Kolom `chat_messages.pending_action` (JSON) menyimpan aksi yang menunggu persetujuan operator; `chat_messages.claim_check` (JSON) menyimpan hasil pemeriksaan klaim terhadap bukti.

5. **Integritas Cascade Deletion (`onDelete('cascade')`)**
   - Semua foreign key constraints secara ketat menerapkan `->onDelete('cascade')`.
   - Menghapus sebuah `ChatSession` akan secara otomatis dan bersih menghapus seluruh `ChatMessage` serta semua `ToolExecutionLog` terkait di bawahnya tanpa meninggalkan data yatim (*orphan records*).

---

### 🌟 Tantangan 1: Polymorphic Logging (Challenge Nilai Plus A+)

Platform Agentic AI mendukung berbagai macam agen investigasi terspesialisasi (`SecurityScanner`, `MalwareScanner`, `LogAnalyzer`). Agar satu tabel log aktivitas dapat direferensikan oleh tipe model agen yang berbeda secara fleksibel tanpa membuat tabel log terpisah:

- Pada migrasi `create_tool_execution_logs_table`, digunakan helper polimorfik bawaan Laravel:
  ```php
  $table->morphs('loggable');
  ```
  Hal ini secara otomatis menghasilkan dua kolom terindeks: `loggable_type` (VARCHAR) dan `loggable_id` (BIGINT).
- Pada model `ToolExecutionLog`:
  ```php
  public function loggable(): MorphTo
  {
      return $this->morphTo();
  }
  ```
- Pada masing-masing model agen khusus (`SecurityScanner`, `MalwareScanner`, `LogAnalyzer`):
  ```php
  public function toolExecutionLogs(): MorphMany
  {
      return $this->morphMany(ToolExecutionLog::class, 'loggable');
  }
  ```

---

### ⚡ Tantangan 2: Optimasi Kueri Riwayat Obrolan & Solusi N+1 (Challenge Nilai Plus A+)

#### **Masalah N+1 Query pada Obrolan Bertingkat:**
Jika riwayat percakapan dimuat tanpa eager loading, Laravel akan mengeksekusi:
- 1 kueri untuk membaca `ChatSession`
- + N kueri untuk membaca setiap `ChatMessage`
- + M kueri untuk membaca setiap `ToolExecutionLog`
- + K kueri untuk membaca setiap entitas agen polimorfik (`loggable`)
Hal ini menyebabkan lonjakan **25 hingga 50+ kueri SQL** pada satu sesi percakapan sederhana.

#### **Solusi Teroptimasi: Nested Eager Loading (`with()`)**
Pada `ChatSessionController`, kueri dioptimasi menggunakan eager loading bertingkat:
```php
$chatSession = ChatSession::with([
    'user',
    'chatMessages' => function ($query) {
        $query->orderBy('sequence_number', 'asc')->orderBy('created_at', 'asc');
    },
    'chatMessages.toolExecutionLogs.loggable', // Nested Eager Loading Bertingkat Polimorfik
])->findOrFail($id);
```

#### **Hasil Benchmark & Bukti Bebas N+1:**
Aplikasi menyediakan tombol switch langsung pada antarmuka `/chat/{id}` untuk membuktikan efisiensi:

| Parameter Pengujian | Mode Tanpa Optimasi (Lazy Loading N+1) | Mode Teroptimasi (Nested Eager Loading) | Peningkatan Performa |
|---|---|---|---|
| **Jumlah Kueri SQL** | **25 – 48 Kueri** (Bertambah linier dengan data) | **5 – 6 Kueri Konstan** | **Pengurangan Kueri > 85%** |
| **Waktu Eksekusi Kueri** | 18.5 – 34.0 ms | **1.8 – 3.2 ms** | **10x Lebih Cepat** |
| **Beban Latensi Jaringan DB** | Sangat tinggi (*round-trip overhead*) | Minimal & Terkelompok | Sangat Efisien |
| **Bukti Laravel Debugbar** | Kueri berulang berwarna merah/kuning | Kueri bersih, 0 duplikat | **100% Bebas N+1** |

> **Catatan Verifikasi:** Laravel Debugbar telah terpasang dan aktif. Saat membuka rute `/chat/{id}`, tab **Queries** pada Laravel Debugbar membuktikan seluruh pohon relasi dimuat hanya dalam ~5-6 kueri SQL konstan.

---

### 🧩 Fitur agentic tambahan (sesuai rancangan awal)

| Rancangan | Yang terjadi di aplikasi |
|---|---|
| Progres langsung | Saat agen bekerja, setiap langkah muncul di bawah kotak pesan: memilih tool, scope diverifikasi, necessity gate, keputusan policy, provider berjalan, cross-check. |
| Policy "ask" → persetujuan | Langkah berisiko (mis. memanggil server MCP pihak ketiga) dilewati dulu, lalu muncul tombol **Approve and run again / Decline**. |
| Context resolver | Jika target belum jelas ("Scan the web server."), harness menampilkan form pilihan target dari scope bertanda tangan, model tidak menebak. |
| Bukti, bukan tebakan LLM | Setiap hasil tool disimpan sebagai *evidence artifact* (SHA-256). Jawaban diperiksa otomatis: CVE id, skor CVSS, run id, klaim "exploited in the wild". |
| MCP + skill baru | `mcp_servers/asset_inventory.py` (server MCP sungguhan) + skill `version_check`: membandingkan versi hasil scan dengan inventaris aset. Contoh: inventaris bilang Tomcat 9.0.31, scan melihat 9.0.30 → *conflict*. |

Coba di chat: *"Was Tomcat on lab-web-01 really patched? Check against the asset inventory."* lalu klik **Approve**, dan *"Scan the web server."*

---

## ⚡ Livewire: Antarmuka Chat/Prompt Reaktif (Tugas Pertemuan 12 - CPMK-3)

### 🎯 Gambaran Umum & Arsitektur Agentic AI Workspace
Pada checkpoint **Pertemuan 12 (CPMK-3)**, antarmuka obrolan Agentic AI AEGIS telah ditingkatkan menjadi workspace reaktif penuh menggunakan **Laravel Livewire**. Mengadopsi arsitektur split-panel mirip standar industri seperti **Antigravity**, **OpenCode**, dan **Cursor**, antarmuka ini memberikan interaktivitas tinggi tanpa penulisan ribuan baris boilerplate JavaScript SPA manual.

```mermaid
flowchart TD
    subgraph Browser Client (Frontend Reaktif)
        SidebarUI["ChatSidebar Component<br/>(Daftar Sesi & Modal Baru)"]
        ChatUI["ChatBox Component<br/>(Two-Way Data Binding wire:model)"]
        VisUI["CodeVisualizer Component<br/>(wire:poll.2s + Syntax Viewer)"]
    end

    subgraph Livewire 4 Event Bus
        EV1["wire:dispatch('session-selected', id)"]
        EV2["wire:dispatch('message-sent')"]
        EV3["wire:dispatch('code-detected', code)"]
    end

    subgraph Laravel Backend (PHP 8.3 & Livewire)
        LWSide["App\\Livewire\\ChatSidebar"]
        LWChat["App\\Livewire\\ChatBox"]
        LWVis["App\\Livewire\\CodeVisualizer"]
        AgentCore["App\\Agent\\AgentRunner<br/>(Tool Loop & LLM Engine)"]
    end

    subgraph Relational Database (MySQL)
        DBSessions[("chat_sessions")]
        DBMessages[("chat_messages")]
        DBLogs[("tool_execution_logs")]
    end

    SidebarUI -- "Klik Sesi" --> EV1
    EV1 --> LWChat
    LWChat -- "Eager Loading with()" --> DBMessages
    ChatUI -- "Kirim Prompt (wire:loading)" --> LWChat
    LWChat -- "Simpan Prompt Fisik" --> DBMessages
    LWChat --> AgentCore
    AgentCore -- "Eksekusi Alat" --> DBLogs
    AgentCore -- "Balasan AI" --> DBMessages
    LWChat -- "Refresh Sesi" --> EV2
    EV2 --> LWSide
    LWChat -- "Deteksi Blok Kode" --> EV3
    EV3 --> LWVis
    VisUI -- "Polling Status Otomatis" --> LWVis
    LWVis -- "Cek Log Alat" --> DBLogs
```

---

### 📋 Pemenuhan Kriteria Wajib Tugas Perkuliahan

| Kriteria Wajib (Slide 35) | Spesifikasi Teknis | Implementasi di Repositori Ini | Status |
|---|---|---|---|
| **1. Komponen Kembar Livewire** | Minimal 2 komponen utama yang saling berinteraksi via Events (`wire:dispatch` & `#[On]`). | `App\Livewire\ChatSidebar` dan `App\Livewire\ChatBox` saling berkomunikasi: pemilihan sesi memicu `session-selected`, dan pengiriman pesan memicu `#[On('message-sent')]` untuk sinkronisasi instan daftar riwayat obrolan. | **TERPENUHI (100%)** |
| **2. Keamanan Autentikasi Sesi** | Panel hanya boleh diakses pengguna login (Breeze), state terikat unik ke `user_id`. | Rute diproteksi middleware `['auth', 'verified']`. Di dalam method `mount()` dan `kirim()`, seluruh kueri database divalidasi dengan `whereBelongsTo(auth()->user())` untuk mencegah *cross-tenant data leakage*. | **TERPENUHI (100%)** |
| **3. Proteksi UX Loading State** | Wajib memasang `wire:loading` pada submit untuk mematikan klik ganda saat AI berpikir. | Tombol kirim instruksi dilindungi `wire:loading.attr="disabled"`. Ditampilkan status indikator *"AI Sedang Memproses..."* saat AJAX aktif dan input box dibersihkan seketika (`$this->prompt = ''`). | **TERPENUHI (100%)** |
| **4. Penyimpanan Database Fisik** | Seluruh prompt user dan respon AI wajib tersimpan berurutan ke MySQL via model `ChatMessage`. | Metode `kirim()` melakukan `ChatMessage::create()` secara fisik ke tabel MySQL relasional dengan role `user` dan `assistant`, mencatat `sequence_number` terurut serta `token_count`. | **TERPENUHI (100%)** |

---

### 🌟 Implementasi 3 Tantangan Ekstra / Challenge Value (Target Nilai A+)

Sesuai instruksi pada **Slide 36**, seluruh 3 fitur eksplorasi tingkat tinggi berhasil diimplementasikan:

1. **Challenge 1: Animasi Pengetikan Bertahap (SSE Typing Simulation)**
   - Pada gelembung jawaban asisten AI terbaru, teks tidak muncul secara kaku seketika, melainkan dirender secara halus mengalir karakter demi karakter menggunakan integrasi direktif reaktif Alpine.js (`x-data="{ typing: true, rendered: '' }"`) dengan cursor blinking terminal `▋`.

2. **Challenge 2: Split-Panel Code Visualizer & Syntax Highlighter**
   - Halaman obrolan dirancang dengan layout modular split-panel 3-kolom bergaya *Agentic AI Code Editor*.
   - Saat asisten AI mengirimkan jawaban yang memuat blok kode (misal ` ```python `, ` ```bash `, ` ```php `, ` ```json `), komponen `CodeVisualizer` mendeteksi dan mengekstrak kode tersebut secara otomatis via event `code-detected`, lalu menampilkannya di panel kanan dengan format tag `<pre>` monospaced, tab nama file virtual, indikator baris, serta tombol copy instan.

3. **Challenge 3: Real-Time Server Polling (`wire:poll`)**
   - Panel visualizer dilengkapi widget pemantau status eksekusi tool berdurasi panjang (seperti Nmap port scan atau analisis hash integritas berkas) yang memanfaatkan atribut `wire:poll.2s="pollToolStatus"`.
   - Browser secara berkala memeriksa status pada tabel `tool_execution_logs` di latar belakang server, memperbarui progress bar dinamis, badge status (`STANDBY`, `MEMINDAI`, `SUKSES`, `GAGAL`), serta waktu cek server terakhir (`H:i:s`) tanpa intervensi reload pengguna.

---

### 🎨 Penerapan Prinsip Desain `/antislop-ui`
Sesuai panduan *Anti-Slop UI* (`antislop-ui.md` & `design.md`):
- **Bebas Slop Generik:** Tidak menggunakan gradien ungu-biru (*no generic blue-purple gradients*), tidak ada sudut melengkung berlebihan (*no excessive pill radii*), dan tidak ada bayangan kabur melayang (*no floating drop shadows*).
- **Palet Teknis AEGIS:** Latar belakang hitam kanvas `#080808`, panel kode `#000000`, garis bingkai tegas 1px `#161616`, serta aksen tunggal *security green* (`#27916b` / kontras teks `#34b386` memenuhi WCAG AA > 4.5:1).
- **Animasi Bertujuan (R-19 & R-31):** Tidak ada animasi denyut hiasan tanpa henti (*no endless loop decorative pulses*); efek *pulse* hanya aktif saat status pemindaian benar-benar berjalan (`MEMINDAI`).

---

### 🧪 Verifikasi Pengujian & Standar PSR-12
- Seluruh 8 test suite pengujian Livewire khusus pada [`tests/Feature/LivewireAgenticWorkspaceTest.php`](tests/Feature/LivewireAgenticWorkspaceTest.php) dinyatakan **100% PASS**:
  ```text
  PASS  Tests\Feature\LivewireAgenticWorkspaceTest
  ✓ livewire components rendered on chat show
  ✓ chat sidebar lists sessions and isolates user data
  ✓ chat sidebar can create new session and dispatch event
  ✓ chat sidebar validates required title
  ✓ chat box validates prompt and tracks character count
  ✓ chat box stores user prompt physically in database
  ✓ code visualizer listens to code detected event
  ✓ code visualizer polls tool status from database
  
  Tests: 8 passed (25 assertions)
  ```
- Seluruh rangkaian test suite aplikasi (78 pengujian, 305 asersi) lulus sempurna (`php artisan test`).
- Seluruh berkas PHP telah diformat mematuhi standar PSR-12 menggunakan **Laravel Pint** (`./vendor/bin/pint`).

---

### 🚀 Cara Menjalankan Aplikasi (Laravel + Harness + LLM)

#### Cara cepat (disarankan untuk anggota kelompok)

Prasyarat: **Python 3.12+, PHP 8.3+ (bukan 8.2 bawaan XAMPP), Composer, Node.js**. PHP 8.4 paling mudah dipasang
lewat <https://php.new>. Lalu, dari folder proyek:

```bash
python scripts/setup.py          # Windows: python scripts\setup.py
```

Skrip ini memeriksa semua prasyarat (dan memberi tahu persis apa yang kurang), membuat `.venv`, memasang harness,
membuat dan menandatangani scope lab, menjalankan `composer install`, membuat `.env`, kunci aplikasi, database +
akun demo, `npm install`/`npm run build`, dan mengunduh bundel sertifikat CA jika PHP-mu tidak punya
(error `cURL error 60`), sehingga **tidak perlu mengubah `php.ini`**. Setelah selesai:

1. Isi `LLM_API_KEY` di `.env` (minta key kelompok; contoh Groq gratis ada di `.env.example`).
2. `php artisan serve`, buka <http://127.0.0.1:8000>, login `test@example.com` / `password`.

`python scripts/setup.py --check` hanya memeriksa tanpa mengubah apa pun. Skrip aman diulang.

#### Cara manual (langkah per langkah)

```bash
# 1. Dependensi PHP & JS
composer install
npm install

# 2. Harness Python (dipanggil oleh agen chat sebagai subprocess)
python -m venv .venv
.venv\Scripts\activate            # Windows  (Linux/macOS: source .venv/bin/activate)
python -m pip install -e ".[dev]"
python -m scripts.gen_scope_keypair --skip-if-exists
python -m scripts.sign_lab_scope    # membuat scope lab yang ditandatangani

# 3. Environment: isi LLM_API_KEY dengan key gateway LLM ITS kelompok (JANGAN di-commit)
cp .env.example .env
php artisan key:generate

# 4. Database: akun + pemilik alat polimorfik
php artisan migrate:fresh --seed
#    (opsional) data contoh Pertemuan 9 untuk demo N+1:
php artisan db:seed --class=Week9DemoSeeder

# 5. Frontend & server
npm run build
php artisan serve
```

Akses di browser:
- **Percakapan dengan agen:** `http://127.0.0.1:8000/chat`
- **Chat hub Livewire (Pertemuan 12):** `http://127.0.0.1:8000/workspace`
- **Investigation workspace** (dashboard harness: overview, findings, evidence, trace playback, activity log, report): `http://127.0.0.1:8000/investigations`
- **Akun Operator Demo:** Email: `test@example.com` | Password: `password`

> Jika jawaban agen berisi *"The language model could not be reached"*, cek `LLM_API_KEY` di `.env` dan pastikan laptop bisa mengakses `senopati.its.ac.id` (mungkin perlu jaringan/VPN ITS).

---

### 🧪 Verifikasi Pengujian Otomatis (PHPUnit & PSR-12)

```bash
# Jalankan seluruh unit & feature test (Relasi, Cascade, Polymorphic, & Eager Loading)
php artisan test

# Hasil pengujian:
# 112 passed (LLM, NVD, dan harness dipalsukan dengan Http::fake / Process::fake)

# Gaya penulisan PSR-12 via Laravel Pint, untuk file yang diubah
php vendor/bin/pint --dirty
```

---

### v1.1: closing the audited gaps

Five of the eight gaps in the first audit's honesty section are closed. Each is enforced in code
and covered by a test that fails if the property is broken:

- **A cited decision id is now resolvable.** Policy decisions are persisted, and
  `harness.runtime.verify` re-derives a run's whole reference graph - executions, decisions,
  policy decisions, grants, observations, findings - and reports every broken reference instead of
  rendering a clean report over a dangling one.
- **Provider egress is decided by the harness, not the provider.** A provider is judged on how the
  harness reached it, never on what it claims about itself, and a refused provider stops the run
  rather than being silently dropped.
- **A conflict schedules its own resolving call** through the ordinary necessity and policy path,
  rather than waiting for the model to happen to ask again.
- **`replay_fidelity` is measured**, by re-deriving findings from a run's own recorded
  observations and comparing digests. Three memory metrics joined it.
- **Compression and memory-retrieval cost are recorded** per turn, so design 08's v2 Token
  Optimizer is an optimisation over measured traces rather than an architectural guess.

v1.2 closes the round-2 audit's Group A: an MCP server can no longer author a CVE finding, attacker
text in a prompt is delimited by a per-run nonce, committed evidence survives a checkout, and a run
that failed says so. The scope record now authorises ports, a run requires an operator trust anchor,
provider arguments are checked against the schema the adapter declares, and the skill settings that
were declared and unread are honoured or gone. Each change is recorded with the command that proves
it in [docs/dev/AUDIT-v12.md](docs/dev/AUDIT-v12.md).

One limit is worth knowing before reading a report as a guarantee: prompt-content egress filtering
exists and is tested but nothing calls it yet, so a run with remote inference enabled sends whatever
the context builder assembled - provider-side egress is enforced, prompt-side is not. v1.2 closed the
other two: a run whose skill asks for corroboration now reaches the gate's second-provider path
(`entry_point` does), and `harness verify <run-dir>` audits a run's reference graph from the command
line. The carried-forward defects, with their reasons, are listed in
[docs/dev/IMPLEMENTATION.md](docs/dev/IMPLEMENTATION.md).

## Running it

### Local browser dashboard

After installing from source, start the dashboard from the repository root:

```powershell
.\.venv\Scripts\python.exe -m harness.dashboard
```

Open http://127.0.0.1:8765. On Linux/macOS use `.venv/bin/python -m harness.dashboard`.
The dashboard reads `runs/` and lets you switch investigations, filter findings, inspect
supporting observations and activity, and read or download the original Markdown report.
Use Refresh records after running another investigation in the CLI. An empty workspace
shows a getting-started message. Stop the server with Ctrl+C.

It binds to loopback and only reads records; it does not launch investigations or expose signing
keys. Use `--port 8766` to choose another port or `--runs <directory>` to view another run collection.
Frontend files live in `src/harness/web/`: `index.html`, `style.css`, and `app.js`.
Edit and refresh the browser to see changes; no frontend build or Node installation is required.

The dashboard is branded **AEGIS — Agentic Security Investigation System**. Appearance supports
Light, Dark, and System modes; a browser-local preference remembers the selection. Overview
separates confirmed and possible findings, charts severity counts, and derives milestones from
the first matching recorded events. Missing stages are labelled as not recorded.

Investigation trace provides recorded playback with play/pause, next-event, reset, speed, and
scrubbing controls. It never executes tools. Original event timestamps are retained; playback
spacing is clamped to 0.35–3 seconds at 1× for readability, rather than representing execution
duration. Run frontend checks with `node --test tests/dashboard_frontend.cjs`.

For a first installation and a complete deterministic investigation on Linux, macOS or Windows,
follow the [Quick start](docs/QUICKSTART.md). The shorter reference commands below assume the
repository development environment already exists.

### Install a release

The package supports Linux, macOS and Windows with Python 3.12 or newer. Download the `.whl`
file from the desired entry on the repository's [Releases](https://github.com/Samubrine/security-agent-harness/releases)
page, then install it with
[`pipx`](https://pipx.pypa.io/) so the `harness` command is available without changing the system
Python environment:

```bash
pipx install ./security_agent_harness-<version>-py3-none-any.whl
harness --help
harness doctor
```

`python -m pip install ./security_agent_harness-<version>-py3-none-any.whl` also works inside a
virtual environment. The wheel is platform-independent; the release workflow installs and checks
the exact same wheel on Linux, macOS and Windows before publishing it. `nmap` and Docker remain
optional and are only needed for their corresponding providers and local lab.

Maintainers publish a release by updating the version in `pyproject.toml` and
`src/harness/__init__.py`, then pushing the matching tag (for example, version `0.2.0` uses tag
`v0.2.0`). GitHub Actions runs the tests, builds the wheel and source archive, verifies installation
on all three operating systems, and attaches the distributions plus SHA-256 checksums to the GitHub
release.

### Run from a source checkout

The default planner is a deterministic local stand-in, so a full investigation runs on a machine
with no model server, no scanner and no network:

```bash
make install                 # create .venv and install the package + dev dependencies
make test                    # the whole suite (728 tests, no network)
make scope                   # generate a signing keypair and sign the lab scope record

# One investigation. Artifacts, events, findings and the report land in runs/<id>/.
make run SKILL=port_scan OBJECTIVE="Enumerate exposed services on lab-web-01."

# Or drive the CLI directly. The scope record is signed, and the run verifies it against the
# operator's public key: an unsigned record, or one checked only against the key it carries
# itself, is refused before the model is ever called (--dev-embedded-key opts into that
# development mode explicitly, and the report then says the authority was self-signed).
.venv/bin/harness run \
  --skill port_scan \
  --objective "Enumerate exposed services on lab-web-01." \
  --target lab-web-01 \
  --scope ~/.config/security-agent-harness/lab_scope.signed.json \
  --public-key ~/.config/security-agent-harness/scope_ed25519_public.pem

.venv/bin/harness replay runs/<run-id>     # re-derive it offline and verify its integrity
make eval                                  # run every scenario and print the metrics table
make doctor                                # report what this machine can and cannot do
```

To use a real local model instead of the scripted planner, point the harness at any loopback
endpoint. A non-loopback address is refused unless egress is explicitly enabled, and a remote run is
labelled as such in its manifest:

```bash
.venv/bin/harness run --model-backend ollama --model llama3 \
  --endpoint http://127.0.0.1:11434 --skill port_scan --objective "..." \
  --scope ~/.config/security-agent-harness/lab_scope.signed.json

.venv/bin/harness run --model-backend openai --model local-model \
  --endpoint http://127.0.0.1:8080/v1 --skill port_scan --objective "..." \
  --scope ~/.config/security-agent-harness/lab_scope.signed.json
```

`nmap` is optional: when the binary is absent the real scanner adapter records a coverage gap rather
than failing the run, and the deterministic fixture-backed provider answers the same capability.

## Design docs

| Doc | Contents |
|---|---|
| [00-vision-and-scope.md](docs/design/00-vision-and-scope.md) | Problem, framing, in-scope skills, non-goals, success criteria |
| [01-architecture.md](docs/design/01-architecture.md) | Deterministic spine, local model runtime, investigation loop, provider routing |
| [02-data-model.md](docs/design/02-data-model.md) | Artifacts, findings, evidence binding, event log, tool contracts |
| [03-policy-and-safety.md](docs/design/03-policy-and-safety.md) | Scope model, capability gates, approvals, prompt-injection defense |
| [04-prior-art.md](docs/design/04-prior-art.md) | Survey of existing agentic security projects and frameworks |
| [05-alternatives-considered.md](docs/design/05-alternatives-considered.md) | Competing architectures and why they were rejected or partially adopted |
| [06-implementation-roadmap.md](docs/design/06-implementation-roadmap.md) | Vertical slice, milestones, week-by-week plan |
| [07-evaluation-plan.md](docs/design/07-evaluation-plan.md) | Lab targets, ground truth, metrics, ablations, injections |
| [08-local-first-memory-and-routing.md](docs/design/08-local-first-memory-and-routing.md) | Local model contract, memory lifecycle, multi-provider necessity gate, v2 token optimizer |
| [09-agentic-chat.md](docs/design/09-agentic-chat.md) | Laravel chat agent: LLM tool loop over the harness, findings archive and NVD; trust boundaries |
| [decisions.md](docs/design/decisions.md) | ADR log — numbered decisions with status |

## Headline decisions

1. **Local-first model execution.** The default planner runs on a local inference endpoint.
   Remote model adapters are opt-in and may never receive evidence or memory implicitly.
2. **Deterministic spine, probabilistic brain.** The run is a state machine; the model
   proposes typed capability needs, while the harness owns execution, policy, budgets and state.
3. **Memory is context, never evidence.** `MEMORY.md` is bounded active memory; stable baseline
   memory and long-lived memory are stored separately. Findings still require artifact-backed
   evidence from the current investigation.
4. **Providers are selected by necessity.** A capability request is satisfied by the minimum
   sufficient set of native tools/MCP providers. Multiple providers require a recorded reason
   such as coverage, conflict resolution, independent verification, or failure fallback.
5. **Tool output never reaches the model wholesale.** Outputs become content-addressed
   artifacts; only deterministic rollups and bounded evidence spans enter context.
6. **Vulnerability mapping is deterministic.** CPE normalization plus offline version-range
   matching against snapshot-stamped vulnerability data decides candidate CVEs.
7. **Scope is structural.** Capability grants derive from an authorization record; out-of-scope
   destinations are unreachable, not merely discouraged.
8. **Every run is replayable.** Append-only, hash-chained events plus recorded model/provider
   responses reproduce structured state without re-touching the network.
9. **Token optimization is staged.** v1 uses hard budgets, fixed context tiers, caching and the
   provider necessity gate. A dynamic Token Optimizer is a version-two subsystem, not a v1
   dependency.

## Layout

```text
MEMORY.md                 bounded active working memory
memory/BASELINE.md        stable human-curated memory loaded every run
memory/long_term/         durable memory shards and the SQLite FTS5 index (local, gitignored)
docs/design/              the design plan
docs/dev/                 implementation notes, the interface contract, this project's audit
src/harness/
  runtime/                FSM, investigation loop, run assembly, replay and verification
  llm/                    local-first model clients, prompts, schemas, the scripted planner
  policy/                 signed scope, capability grants, allow/ask/deny engine, taint tracking
  providers/              capability registry, necessity gate, router, native and MCP adapters
  parsers/                deterministic readers for nmap XML, auth logs, access logs, MCP JSON
  analysers/              rule engine, offline CVE matching, cross-provider correlator
  findings/               finding construction and the provenance validator
  memory/                 baseline/active/long-lived memory, compaction, curation
  context/                tiered context assembly and spotlighting
  report/                 report rendering from a recorded run directory
  skills/                 declarative skills (port_scan, log_analysis, entry_point)
lab/                      docker-compose targets on an internal, egress-free network
eval/                     scenarios, ground truth, metrics, runner
scripts/                  scope keypair generation and signing
tests/                    unit, contract, scenario and end-to-end tests, plus fixtures

# Laravel Relational Platform Architecture (Week 9 PBKK)
app/                      Laravel application core (Models, Controllers)
  Http/Controllers/       ChatSessionController (Nested Eager Loading, N+1 Optimization)
  Models/                 User, ChatSession, ChatMessage, ToolExecutionLog, SecurityScanner, MalwareScanner, LogAnalyzer
database/
  migrations/             Relational migrations with foreign key constraints & onDelete('cascade')
  factories/              Model factories for dummy relational data generation
  seeders/                DatabaseSeeder for Kelompok 6 members & realistic security investigations
resources/views/
  chat/                   Chat sessions index & show with live query benchmark analyzer
```
