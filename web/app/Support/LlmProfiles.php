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

    /** Profiles that represent on-host execution even if later cleared or removed from config. */
    private const LOCAL_KEYS = ['ollama'];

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
                'remote' => self::isRemoteProfile($key, $p),
                'available' => self::isAvailable($p),
            ];
        }

        return $out;
    }

    /**
     * The profile the user is on: their choice while configured, keeping a saved local choice
     * pinned if it becomes unavailable so it fails closed rather than falling back to remote.
     */
    public static function currentKey(?User $user): string
    {
        $defined = self::defined();
        $choice = $user?->llm_profile;
        if (is_string($choice) && $choice !== '') {
            if (isset($defined[$choice]) && self::isAvailable($defined[$choice])) {
                return $choice;
            }

            // GOV-09: never silently promote a saved local choice to a remote default when local is unavailable.
            if (self::isLocalProfile($choice, $defined[$choice] ?? null)) {
                return $choice;
            }
        }

        return self::defaultKey();
    }

    public static function defaultKey(): string
    {
        $defined = self::defined();
        $default = (string) config('agent.llm_default_profile', 'byok');
        if (isset($defined[$default]) && self::isAvailable($defined[$default])) {
            return $default;
        }

        // GOV-09: a local default must not silently promote to a remote profile when local is unavailable.
        $defaultIsLocal = self::isLocalProfile($default, $defined[$default] ?? null);
        foreach ($defined as $key => $profile) {
            if (! self::isAvailable($profile)) {
                continue;
            }
            if ($defaultIsLocal && self::isRemoteProfile($key, $profile)) {
                continue;
            }

            return $key;
        }

        return isset($defined[$default]) ? $default : (string) (array_key_first($defined) ?? $default);
    }

    /**
     * config('agent.llm') with the user's profile applied: what LlmClient, HarnessRunner and the
     * alert pipeline connect to. Returns a non-working config (empty base_url/model, available=false)
     * when the selected profile cannot be used so callers fail closed without remote fallback.
     *
     * @return array<string, mixed>
     */
    public static function configFor(?User $user): array
    {
        $base = (array) config('agent.llm');
        $key = self::currentKey($user);
        $profile = self::defined()[$key] ?? null;
        if ($profile === null || ! self::isAvailable($profile)) {
            return array_replace($base, [
                'base_url' => '',
                'api_key' => null,
                'model' => '',
                'available' => false,
                'profile' => $key,
            ]);
        }

        return array_replace($base, [
            'base_url' => rtrim((string) $profile['base_url'], '/'),
            'api_key' => $profile['api_key'],
            'model' => (string) $profile['model'],
            'available' => true,
            'profile' => $key,
        ]);
    }

    public static function remote(string $key): bool
    {
        return self::isRemoteProfile($key, self::defined()[$key] ?? null);
    }

    /** Whether an endpoint URL leaves this machine (i.e. host is not loopback). */
    public static function isRemoteUrl(?string $baseUrl): bool
    {
        $url = trim((string) $baseUrl);
        if ($url === '') {
            return true;
        }
        $host = strtolower((string) parse_url($url, PHP_URL_HOST));

        return ! in_array($host, self::LOOPBACK, true);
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

    /** @param array<string, mixed>|null $profile */
    private static function isLocalProfile(string $key, ?array $profile): bool
    {
        if ($profile !== null && trim((string) ($profile['base_url'] ?? '')) !== '') {
            return ! self::isRemoteUrl((string) $profile['base_url']);
        }

        return in_array($key, self::LOCAL_KEYS, true);
    }

    /** @param array<string, mixed>|null $profile */
    private static function isRemoteProfile(string $key, ?array $profile): bool
    {
        return ! self::isLocalProfile($key, $profile);
    }

    /** Configured on the server: an endpoint, a model, and a key unless it is local. @param array<string, mixed> $p */
    private static function isAvailable(array $p): bool
    {
        if (trim((string) ($p['base_url'] ?? '')) === '' || trim((string) ($p['model'] ?? '')) === '') {
            return false;
        }

        return ! self::isRemoteUrl((string) $p['base_url']) || trim((string) ($p['api_key'] ?? '')) !== '';
    }
}
