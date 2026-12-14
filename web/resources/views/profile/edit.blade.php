@php
    $saved = session('status');
    $savedAt = now()->setTimezone(config('app.timezone'))->format('H.i');
    $sections = ['akun' => 'Akun dan akses', 'password' => 'Password', 'model-ai' => 'Model AI', 'hapus' => 'Hapus akun'];
    $llmProfiles = \App\Support\LlmProfiles::all();
    $llmCurrent = \App\Support\LlmProfiles::currentKey($user);
    $llmChosen = old('llm_profile', $llmCurrent);
    $llmRemote = collect($llmProfiles)->map(fn ($p) => $p['remote'])->all();
@endphp
<x-console-layout title="Pengaturan">
    <div class="page-head">
        <div>
            <h1>Pengaturan</h1>
            <p class="sub">Data akunmu dan cara masuk ke AEGIS.</p>
        </div>
        @if (in_array($saved, ['profile-updated', 'password-updated', 'llm-updated'], true))
            <span class="saved" role="status"><svg class="ico" style="width:16px;height:16px" aria-hidden="true"><use href="#i-check"/></svg>Tersimpan {{ $savedAt }}</span>
        @endif
    </div>

    <div class="settings" x-data="{ active: location.hash.slice(1) || 'akun' }" @hashchange.window="active = location.hash.slice(1) || 'akun'">
        <nav class="toc" aria-label="Bagian pengaturan">
            @foreach ($sections as $id => $label)
                <a href="#{{ $id }}" @click="active = '{{ $id }}'" :class="{ 'is-active': active === '{{ $id }}' }" @class(['is-active' => $loop->first])>{{ $label }}</a>
            @endforeach
        </nav>

        <div>
            <section class="panel" id="akun" aria-labelledby="akun-title">
                <h2 id="akun-title">Akun dan akses</h2>
                <p class="panel-sub">Nama dan email yang dipakai AEGIS untuk menghubungimu.</p>
                <form method="POST" action="{{ route('profile.update') }}">
                    @csrf
                    @method('patch')
                    <div class="grid-fields">
                        <div class="field">
                            <label class="label" for="name">Nama</label>
                            <input id="name" class="input" name="name" value="{{ old('name', $user->name) }}" required autocomplete="name"
                                   @error('name') aria-invalid="true" aria-describedby="name-error" @enderror>
                            <x-field-error name="name" />
                        </div>
                        <div class="field">
                            <label class="label" for="email">Email</label>
                            <input id="email" class="input" type="email" name="email" value="{{ old('email', $user->email) }}" required autocomplete="username"
                                   @error('email') aria-invalid="true" aria-describedby="email-error" @enderror>
                            <x-field-error name="email" />
                        </div>
                    </div>
                    <div class="form-foot">
                        <button type="submit" class="btn btn-primary">Simpan</button>
                        @if ($saved === 'profile-updated')<span class="saved">Nama dan email tersimpan.</span>@endif
                    </div>
                </form>
            </section>

            <section class="panel" id="password" aria-labelledby="password-title">
                <h2 id="password-title">Password</h2>
                <p class="panel-sub">Ganti password kalau kamu curiga ada orang lain yang tahu.</p>
                <form method="POST" action="{{ route('password.update') }}">
                    @csrf
                    @method('put')
                    <input id="password-username" type="text" value="{{ $user->email }}" autocomplete="username" class="sr-only" tabindex="-1" aria-hidden="true" readonly>
                    <div class="grid-fields">
                        <div class="field">
                            <label class="label" for="current_password">Password sekarang</label>
                            <x-password-input id="current_password" name="current_password" bag="updatePassword" placeholder="Password sekarang" />
                            <x-field-error name="current_password" bag="updatePassword" />
                        </div>
                        <div class="field">
                            <label class="label" for="new_password">Password baru</label>
                            <x-password-input id="new_password" name="password" bag="updatePassword" autocomplete="new-password" placeholder="Minimal 15 karakter" />
                            <p class="muted" style="margin:0;font-size:13px">Minimal 15 karakter. Boleh berupa kalimat; password yang pernah bocor ditolak.</p>
                            <x-field-error name="password" id="new_password" bag="updatePassword" />
                        </div>
                        <div class="field">
                            <label class="label" for="password_confirmation">Ulangi password baru</label>
                            <x-password-input id="password_confirmation" name="password_confirmation" bag="updatePassword" autocomplete="new-password" placeholder="Tulis sekali lagi" />
                            <x-field-error name="password_confirmation" bag="updatePassword" />
                        </div>
                    </div>
                    <div class="form-foot">
                        <button type="submit" class="btn btn-primary">Ganti password</button>
                        @if ($saved === 'password-updated')<span class="saved">Password sudah diganti.</span>@endif
                    </div>
                </form>
            </section>

            {{-- Model AI (#46): the endpoints and keys are set on the server; the owner picks one. Moving
                 from this machine to a remote gateway asks for the password (UI-07, GOV-09). --}}
            <section class="panel" id="model-ai" aria-labelledby="model-ai-title"
                     x-data="{ chosen: @js($llmChosen), remote: @js($llmRemote), currentRemote: @js(\App\Support\LlmProfiles::remote($llmCurrent)) }">
                <h2 id="model-ai-title">Model AI</h2>
                <p class="panel-sub">Model yang dipakai Asisten AI, Investigasi, dan pemeriksaan alert milikmu.</p>
                <form method="POST" action="{{ route('profile.llm') }}">
                    @csrf
                    @method('patch')
                    <div class="log-types llm-profiles" role="radiogroup" aria-labelledby="model-ai-title">
                        @foreach ($llmProfiles as $key => $profile)
                            <label @class(['log-type', 'is-disabled' => ! $profile['available']])>
                                <input type="radio" name="llm_profile" value="{{ $key }}" @checked($llmChosen === $key) @disabled(! $profile['available']) x-model="chosen">
                                <strong>{{ $profile['label'] }}</strong>
                                <small class="mono">{{ $profile['model'] !== '' ? $profile['model'] : 'model belum diatur' }}</small>
                                <small>
                                    @if (! $profile['available'])
                                        Belum diatur di server
                                    @elseif ($profile['remote'])
                                        Dikirim ke server AI di luar mesin ini, setelah data sensitif disamarkan
                                    @else
                                        Berjalan di mesin ini, tidak ada data yang keluar
                                    @endif
                                </small>
                                @if ($key === $llmCurrent)<span class="tag llm-current">Dipakai sekarang</span>@endif
                            </label>
                        @endforeach
                    </div>
                    <x-field-error name="llm_profile" bag="updateLlm" />
                    <div class="field" x-show="remote[chosen] && !currentRemote" @if (! ($errors->updateLlm->has('current_password'))) x-cloak @endif>
                        <label class="label" for="llm_current_password">Password akunmu</label>
                        <x-password-input id="llm_current_password" name="current_password" bag="updateLlm" placeholder="Untuk mengirim data ke luar mesin ini"
                                          x-bind:required="remote[chosen] && !currentRemote" x-bind:disabled="!(remote[chosen] && !currentRemote)" />
                        <x-field-error name="current_password" id="llm_current_password" bag="updateLlm" />
                    </div>
                    <div class="form-foot">
                        <button type="submit" class="btn btn-primary">Simpan model</button>
                        @if ($saved === 'llm-updated')<span class="saved">Model AI tersimpan.</span>@endif
                    </div>
                </form>
            </section>

            <section class="panel is-danger" id="hapus" aria-labelledby="hapus-title">
                <div class="danger-row">
                    <div>
                        <h2 id="hapus-title">Hapus akun</h2>
                        <p>Semua server, log, dan riwayat alert ikut terhapus dan tidak bisa dikembalikan.</p>
                    </div>
                    <button type="button" class="btn btn-danger" data-dialog-open="confirm-delete" aria-haspopup="dialog">Hapus akun</button>
                </div>
            </section>
        </div>
    </div>

    <dialog class="modal" id="confirm-delete" aria-labelledby="confirm-delete-title" @if ($errors->userDeletion->isNotEmpty()) data-open @endif>
        <form method="POST" action="{{ route('profile.destroy') }}">
            @csrf
            @method('delete')
            <h2 id="confirm-delete-title">Hapus akun ini?</h2>
            <p>Tulis passwordmu untuk memastikan. Semua data AEGIS milikmu hilang permanen.</p>
            <div class="field">
                <label class="label" for="delete_password">Password</label>
                <x-password-input id="delete_password" name="password" bag="userDeletion" />
                <x-field-error name="password" id="delete_password" bag="userDeletion" />
            </div>
            <div class="form-foot" style="justify-content:flex-end">
                <button type="button" class="btn btn-ghost" data-dialog-close>Batal</button>
                <button type="submit" class="btn btn-danger">Hapus akun</button>
            </div>
        </form>
    </dialog>
</x-console-layout>
