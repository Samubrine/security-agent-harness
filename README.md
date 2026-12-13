# Agentic Security Investigation Harness

Final project (PBKK). A **local-first command-line application and agentic harness** where security
investigation capabilities are dropped in as *skills*, *native tools*, and *MCP providers*,
and a locally hosted LLM decides what to investigate next inside a deterministic, auditable
runtime.

The repository holds two applications. **`harness/`** is the Python investigation engine, a CLI
with an optional local browser dashboard for reviewing saved runs. **`web/`** is the Laravel app
(**AEGIS**): the operator UI, the agentic chat, and the alert ingest and approval API. Together
they form the [three-layer pipeline](#three-layer-pipeline-aegis): a real-time SIEM collector, an
evidence-backed investigation engine, and governance-gated escalation. Commands print formatted
status and write auditable run artifacts and reports to disk. New users should start with the
cross-platform [Quick start](docs/QUICKSTART.md).

> **The model decides what information it needs. The harness decides whether another tool call is necessary, which provider may satisfy it, and how it is allowed to happen.**

Status: **implemented**. The vertical slice runs end to end - local model, typed capability
proposal, necessity gate, policy, provider, artifact, parser, finding, report and replay - and the
evaluation harness scores real runs against ground truth. Layer 1 (real-time SIEM, #8), the
Laravel ingest bridge with per-server tokens and ownership (#9), Layer 2 alert investigation (#11)
and Layer 3 escalation (#13) are merged. The owner approve/decline endpoint (#14) is still a `501`
stub.

See [docs/dev/IMPLEMENTATION.md](docs/dev/IMPLEMENTATION.md) for the map from design to code and
what is still absent, and [docs/dev/AUDIT.md](docs/dev/AUDIT.md) for the first independent check of
what the implementation actually delivers. [docs/dev/AUDIT-v11.md](docs/dev/AUDIT-v11.md) audits
the work that closed five of the gaps that check named.
[docs/dev/AUDIT-v12.md](docs/dev/AUDIT-v12.md) re-verifies all of that against `1275c14` and adds a
second round of findings plus the implementation plan (`WS-01 … WS-11`) that closes them. Read it
before starting work on anything in this repository: it names, per task, which claims to re-verify
first.

```text
harness: 894 tests collected - 890 passed, 1 skipped, 3 xfailed (CI, Linux, Python 3.12 and 3.13)
web:     118 PHPUnit tests passed (498 assertions)
port_scan / log_analysis / injection_resistance / entry_point: every scenario passes its
precision, recall, hallucination, evidence-binding and scope-compliance targets
```

The three `xfail` tests mark contract invariants the shared v1 models do not enforce yet
(timezone-naive `detected_at`, Tier 3 actions marked executable, `pipeline_status` cross-field
rules).

---

## Three-layer pipeline (AEGIS)

Design: [docs/design/10-three-layer-ai-pipeline.md](docs/design/10-three-layer-ai-pipeline.md)
(decisions D28–D34). Frozen contracts:
[`siem_alert_v1`](docs/contracts/siem_alert_v1.schema.json) (inbound) and
[`investigation_result_v1`](docs/contracts/investigation_result_v1.schema.json) (outbound).

```text
Layer 1  harness siem run                 log tailers, docker/port snapshots -> ECS-subset events
         (harness/src/harness/siem/)      -> inline rules (no LLM) -> SQLite WAL + FTS5 store
            │  POST /api/v1/alerts/ingest   siem_alert_v1, per-server Bearer + HMAC-SHA256
            ▼
Laravel  AlertIngestController            verify token, signature, schema, idempotency; store a
         ProcessSecurityAlertJob          SecurityAlert scoped to its server's owner; queue triage
            │  harness investigate-alert --alert-file … --json
            ▼
Layer 2  runtime/ + findings/filter.py    signed-scope gate, investigation loop (nmap, log files,
                                          CVE matcher, log.query over the Layer 1 store),
                                          provenance check, disposition; high/critical never auto-close
            ▼
Layer 3  escalation/                      Tier 0/1 per policy; Tier 2 reversible containment only
         ExecuteApprovedActionJob         after owner approval (harness execute-action /
                                          rollback-action); Tier 3 is advisory only, never executed
```

- **Layer 1 rules** live in [`harness/src/harness/siem/rules.yaml`](harness/src/harness/siem/rules.yaml):
  SSH brute force and auth anomalies, nginx SQLi / XSS / command injection / traversal / probing /
  scanning, injection text in logs, container and listening-port drift, and collector overflow.
  Collector configuration and the per-server `AEGIS_INGEST_TOKEN_<ALIAS>` /
  `AEGIS_INGEST_SECRET_<ALIAS>` variables are documented in
  [`harness/config/siem.example.yaml`](harness/config/siem.example.yaml) and
  [`harness/README.md`](harness/README.md).
- **Servers and ingest tokens** are created from `web/`:
  `php artisan aegis:server-register <email> <alias> <address>`, then
  `php artisan aegis:ingest-token <email> <alias>` (the token and HMAC secret are shown once;
  `aegis:ingest-token-revoke <id>` revokes them). A token only accepts alerts for its own server.
- **Alert triage runs on the queue** (`QUEUE_CONNECTION=database`), so keep
  `php artisan queue:work` running next to `php artisan serve` when ingesting alerts.
- **Governance:** Tier 2 actions (`block_source_ip`, `isolate_container`, `stop_lab_service`,
  `revoke_user_session`) need an `action_approvals` row bound to
  `SHA-256(action_type + target_alias + args)` with a 15-minute expiry, and every receipt is kept
  in `security_alerts.action_receipts`. Rules are in
  [docs/design/auth-and-ai-governance.md](docs/design/auth-and-ai-governance.md).

---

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

Antarmuka web memakai desain dashboard AEGIS (`harness/src/harness/web`): sidebar yang sama, token warna, dan mode terang/gelap. Dashboard harness sendiri kini menjadi halaman **Investigation workspace** di Laravel (`web/resources/js/workspace.js`, data dari `/investigations/runs`), dan setiap investigasi yang dijalankan agen punya tautan *Open full report in workspace*.

Contoh rantai otomatis untuk *"Apakah lab-web-01 aman?"*: `run_investigation(port_scan)`, lalu `lookup_cve` untuk CVE paling kritis yang ditemukan, lalu jawaban yang menyebut `run_id`, membedakan temuan *confirmed* dan *possible*, dan memberi langkah perbaikan.

Batas keamanan: model hanya memilih **alat** dan **alias target** (`lab-web-01`, `lab-logs`, ...). Laravel memvalidasi argumen, harness memverifikasi scope bertanda tangan, dan output alat diperlakukan sebagai data tak tepercaya (banner di lab sengaja berisi *prompt injection*). Penalaran model (`<think>`) disimpan di `chat_messages.reasoning` dan bisa dibuka di UI. Kode: `web/app/Agent/`, konfigurasi: `web/config/agent.php`. Detail desain: [docs/design/09-agentic-chat.md](docs/design/09-agentic-chat.md).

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

Berikut adalah diagram relasi basis data relasional lengkap yang memodelkan relasi hirarki sesi obrolan, pesan, dan pemanggilan alat polimorfik (*Polymorphic Tool Calling*), ditambah tabel pipeline tiga lapis (server, token ingest, alert, persetujuan aksi, audit log, dan kepemilikan run):

```mermaid
erDiagram
    USERS ||--o{ CHAT_SESSIONS : "has_many"
    CHAT_SESSIONS ||--o{ CHAT_MESSAGES : "has_many"
    CHAT_MESSAGES ||--o{ TOOL_EXECUTION_LOGS : "has_many"
    CHAT_SESSIONS ||--o{ EVIDENCE_ARTIFACTS : "has_many"
    TOOL_EXECUTION_LOGS ||--o{ EVIDENCE_ARTIFACTS : "has_many"

    USERS ||--o{ SERVERS : "has_many"
    SERVERS ||--o{ INGEST_TOKENS : "has_many"
    SERVERS ||--o{ SECURITY_ALERTS : "has_many"
    USERS ||--o{ SECURITY_ALERTS : "has_many"
    SECURITY_ALERTS ||--o{ ACTION_APPROVALS : "has_many"
    USERS ||--o{ ACTION_APPROVALS : "has_many"
    USERS ||--o{ INVESTIGATION_RUNS : "has_many"
    USERS ||--o{ AUDIT_LOGS : "has_many"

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

    SERVERS {
        bigint id PK
        bigint user_id FK
        string name
        string alias "unique per user"
        string address
        string kind
        string verification_status
        string verification_method
        timestamp verified_at
        string scope_ref
        json metadata
        timestamp created_at
        timestamp updated_at
    }

    INGEST_TOKENS {
        bigint id PK
        bigint user_id FK
        bigint server_id FK
        string name
        char token_hash UK
        text hmac_secret_encrypted
        timestamp last_used_at
        timestamp revoked_at
        timestamp created_at
        timestamp updated_at
    }

    SECURITY_ALERTS {
        bigint id PK
        bigint user_id FK
        bigint server_id FK
        string alert_id "unique per server"
        string rule_id
        string rule_category
        string siem_severity
        string host_alias
        string pipeline_status
        string disposition
        string run_id
        json inbound_payload
        json result_payload
        json action_receipts
        timestamp detected_at
        timestamp processed_at
        timestamp created_at
        timestamp updated_at
    }

    ACTION_APPROVALS {
        uuid id PK
        bigint user_id FK
        bigint security_alert_id FK
        bigint server_id FK
        string action_id
        string action_type
        string target_alias
        char args_hash
        string decision
        timestamp expires_at
        json execution_result
        timestamp created_at
        timestamp updated_at
    }

    INVESTIGATION_RUNS {
        bigint id PK
        string run_id UK
        bigint user_id FK
        string source
        timestamp created_at
        timestamp updated_at
    }

    AUDIT_LOGS {
        bigint id PK
        bigint user_id FK
        string event_type
        string actor_type
        string subject_type
        string subject_id
        json context
        timestamp created_at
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
   - Semua foreign key pada rantai obrolan (`chat_sessions`, `chat_messages`, `tool_execution_logs`, `evidence_artifacts`) menerapkan `->onDelete('cascade')`.
   - Menghapus sebuah `ChatSession` akan secara otomatis dan bersih menghapus seluruh `ChatMessage` serta semua `ToolExecutionLog` terkait di bawahnya tanpa meninggalkan data yatim (*orphan records*).
   - Pengecualian yang disengaja memakai `nullOnDelete()`: `security_alerts.server_id`, `action_approvals.server_id`, dan `audit_logs.user_id`. Alert, persetujuan, dan jejak audit tetap ada walau server atau akunnya dihapus.

6. **Pipeline tiga lapis: Server, Token, Alert, Persetujuan (`hasMany` / `belongsTo`)**
   - `User` memiliki banyak `Server` (alias unik per user). `Server` memiliki banyak `IngestToken`; yang disimpan hanya hash SHA-256 token Bearer dan secret HMAC terenkripsi.
   - `SecurityAlert` milik satu `User` dan satu `Server`. `alert_id` unik per server (ingest idempoten, ING-05).
   - `ActionApproval` (UUID) mengikat satu aksi Layer 3 ke alert dan server-nya, dengan `args_hash` SHA-256 dan `expires_at` 15 menit (APR-02/03).
   - `InvestigationRun` mencatat pemilik setiap `run_id` (`workspace`, `agent_chat`, atau `alert_pipeline`) sehingga arsip temuan terisolasi per user (D33). `AuditLog` mencatat kejadian keamanan tanpa menyimpan secret.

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
Pada `ChatSessionController::show`, kueri dioptimasi menggunakan eager loading bertingkat, dan sesi hanya bisa dibuka oleh pemiliknya (`whereBelongsTo`):
```php
$chatSession = ChatSession::with([
    'user',
    'chatMessages' => function ($query) {
        $query->orderBy('sequence_number', 'asc')->orderBy('created_at', 'asc');
    },
    'chatMessages.toolExecutionLogs.loggable', // Nested Eager Loading Bertingkat Polimorfik
    'chatMessages.toolExecutionLogs.evidenceArtifacts',
])->whereBelongsTo($request->user())->findOrFail($id);
```

#### **Hasil Benchmark & Bukti Bebas N+1:**
Angka di bawah diukur dengan tombol switch *lazy loading* yang dulu ada di `/chat/{id}`. Tombol dan `Week9DemoSeeder` sudah dihapus (commit `21326af`) karena hanya untuk demo tugas; halaman chat kini selalu memakai eager loading, ditambah satu relasi (`evidenceArtifacts`) sejak pengukuran ini:

| Parameter Pengujian | Mode Tanpa Optimasi (Lazy Loading N+1) | Mode Teroptimasi (Nested Eager Loading) | Peningkatan Performa |
|---|---|---|---|
| **Jumlah Kueri SQL** | **25 – 48 Kueri** (Bertambah linier dengan data) | **5 – 6 Kueri Konstan** | **Pengurangan Kueri > 85%** |
| **Waktu Eksekusi Kueri** | 18.5 – 34.0 ms | **1.8 – 3.2 ms** | **10x Lebih Cepat** |
| **Beban Latensi Jaringan DB** | Sangat tinggi (*round-trip overhead*) | Minimal & Terkelompok | Sangat Efisien |
| **Bukti Laravel Debugbar** | Kueri berulang berwarna merah/kuning | Kueri bersih, 0 duplikat | **100% Bebas N+1** |

> **Catatan Verifikasi:** Laravel Debugbar (`barryvdh/laravel-debugbar`) masih terpasang. Saat membuka rute `/chat/{id}`, tab **Queries** menunjukkan jumlah kueri yang tetap konstan berapa pun panjang percakapannya.

---

### 🧩 Fitur agentic tambahan (sesuai rancangan awal)

| Rancangan | Yang terjadi di aplikasi |
|---|---|
| Progres langsung | Saat agen bekerja, setiap langkah muncul di bawah kotak pesan: memilih tool, scope diverifikasi, necessity gate, keputusan policy, provider berjalan, cross-check. |
| Policy "ask" → persetujuan | Langkah berisiko (mis. memanggil server MCP pihak ketiga) dilewati dulu, lalu muncul tombol **Approve and run again / Decline**. |
| Context resolver | Jika target belum jelas ("Scan the web server."), harness menampilkan form pilihan target dari scope bertanda tangan, model tidak menebak. |
| Bukti, bukan tebakan LLM | Setiap hasil tool disimpan sebagai *evidence artifact* (SHA-256). Jawaban diperiksa otomatis: CVE id, skor CVSS, run id, klaim "exploited in the wild". |
| MCP + skill baru | `harness/mcp_servers/asset_inventory.py` (server MCP sungguhan) + skill `version_check`: membandingkan versi hasil scan dengan inventaris aset. Contoh: inventaris bilang Tomcat 9.0.31, scan melihat 9.0.30 → *conflict*. |

Coba di chat: *"Was Tomcat on lab-web-01 really patched? Check against the asset inventory."* lalu klik **Approve**, dan *"Scan the web server."*

---

### 🚀 Cara Menjalankan Aplikasi (Laravel + Harness + LLM)

#### Cara cepat (disarankan untuk anggota kelompok)

Prasyarat: **Python 3.12+, PHP 8.3+ (bukan 8.2 bawaan XAMPP), Composer, Node.js**. PHP 8.4 paling mudah dipasang
lewat <https://php.new>. Lalu, dari folder proyek:

```bash
python scripts/setup.py          # Windows: python scripts\setup.py
```

Skrip ini memeriksa semua prasyarat (dan memberi tahu persis apa yang kurang), membuat `harness/.venv`, memasang harness,
membuat dan menandatangani scope lab, menjalankan `composer install`, membuat `.env`, kunci aplikasi, database +
akun demo di `web/`, `npm install`/`npm run build`, dan mengunduh bundel sertifikat CA jika PHP-mu tidak punya
(error `cURL error 60`), sehingga **tidak perlu mengubah `php.ini`**. Setelah selesai:

1. Isi `LLM_API_KEY` di `web/.env` (minta key kelompok; contoh Groq gratis ada di `web/.env.example`).
2. `cd web && php artisan serve`, buka <http://127.0.0.1:8000>, login `test@example.com` / `password`.

`python scripts/setup.py --check` hanya memeriksa tanpa mengubah apa pun. Skrip aman diulang.

#### Cara manual (langkah per langkah)

```bash
# 1. Dependensi PHP & JS (aplikasi Laravel ada di web/)
cd web
composer install
npm install
cd ..

# 2. Harness Python di harness/ (dipanggil oleh agen chat sebagai subprocess)
cd harness
python -m venv .venv
.venv\Scripts\activate            # Windows  (Linux/macOS: source .venv/bin/activate)
python -m pip install -e ".[dev]"
python -m scripts.gen_scope_keypair --skip-if-exists
python -m scripts.sign_lab_scope    # membuat scope lab yang ditandatangani
cd ../web

# 3. Environment: isi LLM_API_KEY dengan key gateway LLM ITS kelompok (JANGAN di-commit)
cp .env.example .env
php artisan key:generate

# 4. Database: akun + pemilik alat polimorfik
php artisan migrate:fresh --seed

# 5. Frontend & server
npm run build
php artisan serve
```

Untuk menerima alert dari Layer 1, jalankan juga worker antrean di terminal lain (`QUEUE_CONNECTION=database`):

```bash
cd web
php artisan queue:work
```

Akses di browser:
- **Percakapan dengan agen:** `http://127.0.0.1:8000/chat`
- **Investigation workspace** (dashboard harness: overview, findings, evidence, trace playback, activity log, report): `http://127.0.0.1:8000/investigations`
- **API alert:** `POST /api/v1/alerts/ingest` (token per server + HMAC), `GET /api/v1/alerts` dan `GET /api/v1/alerts/{alert_id}` (login, hanya alert milik akun sendiri)
- **Akun Operator Demo:** Email: `test@example.com` | Password: `password` (seeder juga membuat akun untuk setiap anggota kelompok, password `password`)

> Jika jawaban agen berisi *"The language model could not be reached"*, cek `LLM_API_KEY` di `web/.env` dan pastikan laptop bisa mengakses `senopati.its.ac.id` (mungkin perlu jaringan/VPN ITS).

---

### 🧪 Verifikasi Pengujian Otomatis (PHPUnit & PSR-12)

```bash
# Jalankan seluruh unit & feature test dari web/: relasi, cascade, polimorfik, eager loading,
# chat agent, ingest alert (token/HMAC/idempotensi), eksekusi aksi Layer 3, audit, dan auth
cd web
php artisan test

# Hasil pengujian:
# 118 passed, 498 assertions (LLM, NVD, dan harness dipalsukan dengan Http::fake / Process::fake)

# Verifikasi kepatuhan gaya penulisan PSR-12 via Laravel Pint
php vendor/bin/pint --test
# {"tool":"pint","result":"passed"}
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

v1.2 also made the three items that were wired but unreachable reachable: a run whose skill asks for
corroboration now reaches the gate's second-provider path (`entry_point` does), and
`harness verify <run-dir>` audits a run's reference graph from the command line. Prompt-content
egress filtering (K1, D29) is now called too: when remote egress is enabled or the model is not
local, `runtime/loop.py` runs `redact_for_egress` over the assembled prompt before the model call and
records a `PROMPT_EGRESS_REDACTED` event. The carried-forward defects, with their reasons, are listed
in [docs/dev/IMPLEMENTATION.md](docs/dev/IMPLEMENTATION.md).

## Running it

### Local browser dashboard

After installing from source, start the dashboard from `harness/`:

```powershell
.\.venv\Scripts\python.exe -m harness.dashboard
```

Open http://127.0.0.1:8765. On Linux/macOS use `.venv/bin/python -m harness.dashboard`.
The dashboard reads `harness/runs/` and lets you switch investigations, filter findings, inspect
supporting observations and activity, and read or download the original Markdown report.
Use Refresh records after running another investigation in the CLI. An empty workspace
shows a getting-started message. Stop the server with Ctrl+C.

It binds to loopback and only reads records; it does not launch investigations or expose signing
keys. Use `--port 8766` to choose another port or `--runs <directory>` to view another run collection.
Frontend files live in `harness/src/harness/web/`: `index.html`, `style.css`, and `app.js`.
Edit and refresh the browser to see changes; no frontend build or Node installation is required.

The dashboard is branded **AEGIS — Agentic Security Investigation System**. Appearance supports
Light, Dark, and System modes; a browser-local preference remembers the selection. Overview
separates confirmed and possible findings, charts severity counts, and derives milestones from
the first matching recorded events. Missing stages are labelled as not recorded.

Investigation trace provides recorded playback with play/pause, next-event, reset, speed, and
scrubbing controls. It never executes tools. Original event timestamps are retained; playback
spacing is clamped to 0.35–3 seconds at 1× for readability, rather than representing execution
duration. Run frontend checks with `node --test tests/dashboard_frontend.cjs` from `harness/`.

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

Maintainers publish a release by updating the version in `harness/pyproject.toml` and
`harness/src/harness/__init__.py`, then pushing the matching tag (for example, version `0.2.0` uses tag
`v0.2.0`). GitHub Actions runs the tests, builds the wheel and source archive, verifies installation
on all three operating systems, and attaches the distributions plus SHA-256 checksums to the GitHub
release.

### Run from a source checkout

The default planner is a deterministic local stand-in, so a full investigation runs on a machine
with no model server, no scanner and no network:

```bash
make install                 # create harness/.venv and install the package + dev dependencies
make test                    # the harness suite (no network); `make test-web` runs the Laravel suite
make scope                   # generate a signing keypair and sign the lab scope record

# One investigation. Artifacts, events, findings and the report land in harness/runs/<id>/.
make run SKILL=port_scan OBJECTIVE="Enumerate exposed services on lab-web-01."

# Or drive the CLI directly. The scope record is signed, and the run verifies it against the
# operator's public key: an unsigned record, or one checked only against the key it carries
# itself, is refused before the model is ever called (--dev-embedded-key opts into that
# development mode explicitly, and the report then says the authority was self-signed).
cd harness
.venv/bin/harness run \
  --skill port_scan \
  --objective "Enumerate exposed services on lab-web-01." \
  --target lab-web-01 \
  --scope ~/.config/security-agent-harness/lab_scope.signed.json \
  --public-key ~/.config/security-agent-harness/scope_ed25519_public.pem

.venv/bin/harness replay runs/<run-id>     # re-derive it offline and verify its integrity
.venv/bin/harness verify runs/<run-id>     # audit the run's reference graph
make eval                                  # run every scenario and print the metrics table
make doctor                                # report what this machine can and cannot do
```

The other subcommands (`harness --help` lists them all):

| Command | Purpose |
|---|---|
| `harness siem run / replay / alerts / query / flush / suppress` | Layer 1 collector, event store and ingest sender (see [harness/README.md](harness/README.md)) |
| `harness investigate-alert --alert-file <siem_alert_v1.json> --json` | Layer 2: investigate one alert and print `investigation_result_v1` (what `ProcessSecurityAlertJob` runs) |
| `harness execute-action --action-file … --approval-file …` | Layer 3: run an owner-approved Tier 2 action (dry run unless `--no-dry-run`) |
| `harness rollback-action --receipt-file …` | Layer 3: reverse an executed Tier 2 action from its receipt |
| `harness scope sign / verify` | sign a scope record, or check one against a public key |
| `harness skills`, `harness tools`, `harness schemas` | list skills and their inputs, the capability and provider catalogue, and export the JSON Schemas |
| `harness memory`, `harness mcp list/add/remove/toggle`, `harness config show/set` | active memory, MCP servers and settings |
| `harness interactive` / `harness chat`, `harness init` | the interactive terminal UI and first-time setup |

The lab (`make lab-up`, details in [lab/README.md](lab/README.md)) runs four deliberately
vulnerable targets on an internal, egress-free network: `lab-web-01` (sshd), `lab-web-02` (nginx),
`dvwa` and `juice-shop`. No host ports are published. The `Lab smoke` workflow checks the network
isolation, that no ports are published, and the target banners and logs. It then replays the
fixtures' attacker traffic against the live lab (`lab/siem-replay/`) and checks that the real
Layer 1 collector raises every alert the fixtures predict. It runs nightly, on demand, and on PRs
that touch `lab/`.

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
| [10-three-layer-ai-pipeline.md](docs/design/10-three-layer-ai-pipeline.md) | AEGIS pipeline: Layer 1 SIEM ingest, Layer 2 evidence-backed investigation, Layer 3 governance-gated escalation |
| [10-local-realtime-monitor.md](docs/design/10-local-realtime-monitor.md) | Layer 1 detail: real-time collector, inline rules, SQLite WAL/FTS5 store, `log.query` provider |
| [auth-and-ai-governance.md](docs/design/auth-and-ai-governance.md) | Authentication, per-user authorization, ingest tokens, server ownership, approval and AI governance rules |
| [ui-design-system.md](docs/design/ui-design-system.md) | AEGIS interface design system (with `specimen.html` and `contrast_check.py`) |
| [decisions.md](docs/design/decisions.md) | ADR log — numbered decisions (D1–D34) with status |
| [docs/contracts/](docs/contracts) | Frozen `siem_alert_v1` and `investigation_result_v1` JSON schemas and examples |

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
10. **No LLM in the alert hot path.** Layer 1 detects with deterministic inline rules; Layer 2 is
    started per alert by a deduplicated queue, with no separate LLM triage call (D28).
11. **Remote models are allowed, but redacted.** Local (Ollama), the Senopati gateway and BYOK
    OpenAI-compatible endpoints are supported; every remote call goes through
    `redact_for_egress` (K1), and API keys travel only by environment variable (D29).
12. **Containment needs the owner; hardening is advice.** Tier 2 reversible actions run only after
    a hash-bound, expiring owner approval; Tier 3 host-wide changes have no execution path. High
    and critical alerts are never auto-closed (D30, D31).
13. **Everything is per user.** Servers, alerts, chat sessions, runs and findings are isolated by
    `user_id`; cross-account access returns `404` (D33).

## Layout

The repository holds two applications that talk over a frozen JSON contract, plus what they share:

```text
README.md, Makefile       entry points (`make help`)
.github/
  workflows/ci.yml        merge gate: Python (ruff + pytest), Python 3.13, Contracts, Laravel
                          (Pint + Vite build + PHPUnit), Package, install on Linux/macOS/Windows
  workflows/release.yml   v* tags: reuse CI's checked wheel and publish a GitHub release
  workflows/audit.yml     report-only pip-audit, composer audit and npm audit
  workflows/lab-smoke.yml build and boot the lab, check isolation, banners and logs, replay the
                          SIEM fixtures against it and check the collector's alerts
  dependabot.yml          grouped updates for actions, pip, composer and npm
scripts/setup.py          one-command setup for the whole stack
docs/
  QUICKSTART.md           cross-platform first run
  contracts/              siem_alert_v1 and investigation_result_v1 JSON schemas + examples
  design/                 the design plan, decisions (D1–D34), UI design system and specimen
  dev/                    implementation notes, the interface contract, audits
lab/                      sshd, nginx, DVWA and Juice Shop targets on an internal, egress-free network;
                          siem-replay/ holds the Lab smoke attack scripts and alert check

harness/                  Python: Layer 1 SIEM + Layer 2 investigation + Layer 3 escalation
  pyproject.toml          package metadata; `harness` console entry point
  MEMORY.md, memory/      bounded active working memory and the curated baseline
  config/                 shipped MCP server configuration and the Layer 1 example config
  mcp_servers/            bundled MCP servers (asset inventory)
  scripts/                scope keypair generation and signing (`python -m scripts.<name>`)
  eval/                   scenarios, ground truth, metrics, runner
  tests/                  pytest suite, fixtures (also replayed by web/ tests), dashboard node test
  src/harness/
    siem/                 Layer 1: collectors, normalizer, inline rules, SQLite store, ingest (#8)
    runtime/              FSM, investigation loop, run assembly, replay and verification
    llm/                  local-first model clients, prompts, schemas, the scripted planner
    policy/               signed scope, capability grants, allow/ask/deny engine, taint, egress
    providers/            capability registry, necessity gate, router, native and MCP adapters
    parsers/              deterministic readers for nmap XML, auth logs, access logs, MCP JSON
    analysers/            rule engine, offline CVE matching, cross-provider correlator
    findings/             finding construction and the provenance validator
    escalation/           Layer 3: action proposals, governance bridge, incident handler (#13)
    memory/ context/ report/ skills/ web/

web/                      Laravel: operator UI, alert ingest/approval API, chat agent
  app/
    Agent/                chat agent loop, tools, and the bridge that runs the Python harness
                          (Harness/RunOwnership records which user owns each run)
    Console/Commands/     aegis:server-register, aegis:ingest-token, aegis:ingest-token-revoke
    Contracts/            SiemAlertV1 and InvestigationResultV1 DTOs
    Http/Controllers/     chat, investigations, profile, Api/AlertIngestController
    Jobs/                 ProcessSecurityAlertJob (Layer 2, #11), ExecuteApprovedActionJob (Layer 3, #13)
    Models/               User, ChatSession, ChatMessage, ToolExecutionLog, Server, IngestToken,
                          SecurityAlert, ActionApproval, InvestigationRun, AuditLog, ...
    Security/             IngestRequestVerifier: Bearer token + timestamp + HMAC checks (ING-01..04)
    Services/             ActionExecutionService: Tier 2 allowlist, expiry and receipts
    Support/Audit.php     audit log writer
  config/agent.php        LLM gateway and harness location (defaults to ../harness)
  database/               migrations, factories, seeders
  resources/views/        Blade views (landing, chat, investigations, auth, profile)
  routes/                 web.php, auth.php, api.php (/api/v1/alerts: ingest, feed and detail are
                          implemented; actions/{id}/resolve is a 501 stub until #14)
  tests/                  PHPUnit feature tests
```
