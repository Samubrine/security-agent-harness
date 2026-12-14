<?php

namespace App\Support;

use App\Models\ChatSession;

/**
 * Indonesian labels for the agent modes. The modes themselves (keys, prompts) stay in
 * ChatSession::MODES; this only changes what the chat page shows.
 */
final class ChatModes
{
    private const LABELS = [
        'autonomous_investigation' => ['Investigasi otomatis', 'Menjalankan investigasi dan pencarian sendiri, lalu menindaklanjuti temuannya.'],
        'guided_secops_copilot' => ['Pendamping terpandu', 'Menjelaskan istilah keamanan dengan bahasa sederhana sambil bekerja. Cocok untuk belajar.'],
        'strict_compliance_audit' => ['Audit kepatuhan', 'Formal dan hati-hati; menandai yang belum terverifikasi dan memetakan masalah ke CWE.'],
        'triage_and_containment' => ['Triase dan penanganan', 'Mendahulukan yang mendesak atau sudah dieksploitasi, lengkap dengan langkah penanganan awal.'],
    ];

    /** @return array<string, array{0: string, 1: string}> mode => [label, hint], in the model's order */
    public static function all(): array
    {
        return collect(ChatSession::MODES)
            ->map(fn (array $mode, string $key) => self::LABELS[$key] ?? $mode)
            ->all();
    }

    public static function label(?string $mode): string
    {
        return self::all()[$mode][0] ?? (string) $mode;
    }

    public static function hint(?string $mode): string
    {
        return self::all()[$mode][1] ?? '';
    }
}
