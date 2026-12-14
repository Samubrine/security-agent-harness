<?php

namespace App\Support;

/**
 * Starter questions on an empty chat. General on purpose: they name no host, so they fit any
 * owner's servers, and when a check needs a target the agent asks which server to use.
 */
final class ChatSuggestions
{
    public const ALL = [
        'Apakah serverku aman? Cek dan jelaskan risiko yang paling serius.',
        'Ada yang mencoba masuk ke serverku akhir-akhir ini?',
        'Software apa di serverku yang versinya rentan?',
        'Apa yang sebaiknya aku perbaiki dulu?',
    ];
}
