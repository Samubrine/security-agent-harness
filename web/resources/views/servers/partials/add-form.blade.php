{{-- Tambah server: pick an address AEGIS found by itself (App\Support\ServerCandidates), or type
     one. Choosing fills the fields; both stay editable. $candidates. --}}
@php
    $groups = collect($candidates)->groupBy('group');
    $first = old('alias') !== null ? 'manual' : ($candidates === [] ? 'manual' : '0');
@endphp
<form method="POST" action="{{ route('servers.store') }}" class="add-server"
      x-data="{
          pick: @js($first),
          list: @js($candidates),
          alias: @js(old('alias', $candidates[0]['alias'] ?? '')),
          address: @js(old('address', $candidates[0]['address'] ?? '')),
          choose() {
              if (this.pick === 'manual') { this.alias = ''; this.address = ''; this.$nextTick(() => this.$refs.alias.focus()); return }
              const c = this.list[this.pick]; this.alias = c.alias; this.address = c.address;
          },
      }">
    @csrf
    <div class="field">
        <label class="label" for="server-pick">Server</label>
        <select class="input" id="server-pick" x-model="pick" @change="choose()" aria-describedby="server-pick-hint">
            @foreach ($groups as $group => $items)
                <optgroup label="{{ $group }}">
                    @foreach ($items as $c)
                        <option value="{{ array_search($c, $candidates, true) }}">{{ $c['label'] }}</option>
                    @endforeach
                </optgroup>
            @endforeach
            <option value="manual">Tulis sendiri…</option>
        </select>
        <p class="hint" id="server-pick-hint">
            @if ($candidates === [])
                AEGIS tidak menemukan alamat baru di komputer ini. Tulis nama dan alamat servermu.
            @else
                Ditemukan otomatis dari scope lab dan jaringan komputer ini. Tidak ada yang dipindai.
            @endif
        </p>
    </div>
    <div class="grid-fields">
        <div class="field">
            <label class="label" for="server-alias">Nama server</label>
            <input class="input mono" id="server-alias" name="alias" x-ref="alias" x-model="alias" required maxlength="64" pattern="(?!\d+$)[A-Za-z0-9._\-]+"
                   placeholder="contoh: server-lab" autocomplete="off" aria-describedby="server-alias-hint">
            <p class="hint" id="server-alias-hint">Huruf, angka, titik, strip, atau garis bawah.</p>
            <x-field-error name="alias" />
        </div>
        <div class="field">
            <label class="label" for="server-address">Alamat IP atau domain</label>
            <input class="input mono" id="server-address" name="address" x-model="address" required maxlength="255" placeholder="contoh: 203.0.113.45" autocomplete="off">
            <x-field-error name="address" />
        </div>
    </div>
    <div class="field">
        <label class="label" for="server-password">Password akunmu</label>
        <x-password-input id="server-password" name="current_password" autocomplete="current-password" />
        <p class="hint">Untuk memastikan yang mendaftarkan server ini memang kamu.</p>
        <x-field-error name="current_password" id="server-password" />
    </div>
    <div class="form-foot">
        <button class="btn btn-primary" type="submit">Daftarkan server</button>
        <p class="muted">Server mulai sebagai belum diverifikasi: AEGIS hanya membaca log-nya sampai kepemilikannya terbukti.</p>
    </div>
</form>
