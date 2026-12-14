<?php

/*
 * Indonesian messages for the rules the AEGIS forms use. Rules not listed here fall back to
 * Laravel's English messages. Each message says what is wrong and how to fix it (design.md §6).
 */
return [
    'accepted' => 'Centang :attribute untuk melanjutkan.',
    'confirmed' => ':Attribute tidak sama. Tulis ulang keduanya.',
    'current_password' => 'Password sekarang salah.',
    'email' => 'Tulis email yang lengkap, misalnya nama@email.com.',
    'in' => 'Pilihan :attribute tidak dikenali.',
    'lowercase' => ':Attribute harus huruf kecil semua.',
    'max' => ['string' => ':Attribute maksimal :max karakter.'],
    'min' => ['string' => ':Attribute minimal :min karakter.'],
    'required' => ':Attribute wajib diisi.',
    'string' => ':Attribute harus berupa teks.',
    'unique' => ':Attribute ini sudah terdaftar. Masuk saja, atau pakai email lain.',
    'password' => [
        'letters' => 'Password harus ada hurufnya.',
        'mixed' => 'Password harus ada huruf besar dan huruf kecil.',
        'numbers' => 'Password harus ada angkanya.',
        'symbols' => 'Password harus ada simbolnya.',
        'uncompromised' => 'Password ini pernah bocor di internet. Pilih password lain.',
    ],
    'attributes' => [
        'name' => 'nama',
        'email' => 'email',
        'password' => 'password',
        'current_password' => 'password sekarang',
        'password_confirmation' => 'ulangi password',
        'ownership' => 'pernyataan kepemilikan server',
        'resolution' => 'keputusan',
    ],
];
