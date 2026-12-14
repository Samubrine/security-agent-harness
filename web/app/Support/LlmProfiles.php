<?php

namespace App\Support;

use App\Models\User;

/**
 * The models an owner can pick in Pengaturan (#46, UI-07): Local Ollama, Senopati and BYOK, each
 * defined by the server in config('agent.llm_profiles'). The owner stores only a profile name; the
 * endpoint and API key never leave the server's configuration.
 *
 * A profile is remote when its endpoint is not on this machine: prompts then leave the host (after
 * redact_for_egress, K1), so moving from a local profile to a remote one loosens a bound and needs
 * the password (GOV-09).
 */
final class LlmProfiles
{
    private const LOOPBACK = ['127.0.0.1', 'localhost', '::1', '[::1]'];

    /**
     * Every profile, for the settings page. No API key is included.
     *
     * @return array<string, array{key: string, label: string, model: string, remote: bool, available: bool}>
     */
    public static function all(): array
    {
        $out = [];
        foreach (self::defined() as $key => $p) {
            $out[$key] = [
                'key' => $key,
                'label' => (string) ($p['label'] ?? $key),
                'model' => (string) ($p['model'] ?? ''),
                'remote' => self::isRemote($p),
                'available' => self::isAvailable($p),
            ];
        }

        return $out;
    }

    /** The profile the user is on: their choice while it is still configured, else the default. */
    public static function currentKey(?User $user): string
    {
        $defined = self::defined();
        $choice = $user?->llm_profile;
        if (is_string($choice) && isset($defined[$choice]) && self::isAvailable($defined[$choice])) {
            return $choice;
        }

        return self::defaultKey();
    }

    public static function defaultKey(): string
    {
        $defined = self::defined();
        $default = (string) config('agent.llm_default_profile', 'byok');
        if (isset($defined[$default])) {
            return $default;
        }

        return (string) (array_key_first($defined) ?? 'byok');
    }

    /**
     * config('agent.llm') with the user's profile applied: what LlmClient, HarnessRunner and the
     * alert pipeline connect to.
     *
     * @return array<string, mixed>
     */
    public static function configFor(?User $user): array
    {
        $base = (array) config('agent.llm');
        $profile = self::defined()[self::currentKey($user)] ?? null;
        if ($profile === null) {
            return $base;
        }

        return array_replace($base, [
            'base_url' => rtrim((string) $profile['base_url'], '/'),
            'api_key' => $profile['api_key'],
            'model' => (string) $profile['model'],
        ]);
    }

    public static function exists(string $key): bool
    {
        return isset(self::defined()[$key]);
    }

    public static function available(string $key): bool
    {
        $p = self::defined()[$key] ?? null;

        return $p !== null && self::isAvailable($p);
    }

    public static function remote(string $key): bool
    {
        $p = self::defined()[$key] ?? null;

        return $p === null || self::isRemote($p);
    }

    /**
     * Each profile with base_url, api_key and model filled in from config('agent.llm') where it
     * does not set its own.
     *
     * @return array<string, array<string, mixed>>
     */
    private static function defined(): array
    {
        $base = (array) config('agent.llm');
        $out = [];
        foreach (array_filter((array) config('agent.llm_profiles', []), 'is_array') as $key => $p) {
            foreach (['base_url', 'api_key', 'model'] as $field) {
                if (! array_key_exists($field, $p)) {
                    $p[$field] = $base[$field] ?? null;
                }
            }
            $out[(string) $key] = $p;
        }

        return $out;
    }

    /** @param array<string, mixed> $p */
    private static function isRemote(array $p): bool
    {
        $host = strtolower((string) parse_url((string) ($p['base_url'] ?? ''), PHP_URL_HOST));

        return ! in_array($host, self::LOOPBACK, true);
    }

    /** Configured on the server: an endpoint, and a key unless it is local. @param array<string, mixed> $p */
    private static function isAvailable(array $p): bool
    {
        if (trim((string) ($p['base_url'] ?? '')) === '') {
            return false;
        }

        return ! self::isRemote($p) || trim((string) ($p['api_key'] ?? '')) !== '';
    }
}
