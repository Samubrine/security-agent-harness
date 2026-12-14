<?php

namespace App\Security;

use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\Process;
use RuntimeException;

/**
 * Ed25519 scope signer and verifier matching `harness/src/harness/policy/scope.py` (OWN-03, D26).
 *
 * The signing private key MUST live outside the web root (`public_path()`) and is never passed
 * to `harness` subprocesses. Signing uses the exact `ScopeFile.signing_payload()` canonical JSON
 * shape (payload_version = 2, sorted keys, compact UTF-8, `window.from_at` / `window.to`) so
 * scopes minted by Laravel verify cleanly under `harness.policy.scope.load_scope`.
 */
final class Ed25519ScopeSigner
{
    public const SIGNATURE_ALG = 'ed25519';

    public const PAYLOAD_VERSION = 2;

    /**
     * RFC 8410 SubjectPublicKeyInfo (SPKI) DER prefix for Ed25519 (OID 1.3.101.112).
     */
    private const ED25519_SPKI_PREFIX_HEX = '302a300506032b6570032100';

    /**
     * Generate a PKCS8 Ed25519 private key and SPKI public key outside the web root and harness roots.
     */
    public function generateKeypair(string $privateKeyPath, string $publicKeyPath, bool $overwrite = false): void
    {
        $this->assertPrivateKeyIsolated($privateKeyPath);

        if (! $overwrite && is_file($privateKeyPath)) {
            throw new RuntimeException("Ed25519 private signing key already exists at {$privateKeyPath}; refusing to overwrite.");
        }

        foreach ([dirname($privateKeyPath), dirname($publicKeyPath)] as $dir) {
            if (! is_dir($dir)) {
                mkdir($dir, 0700, true);
            }
        }

        $oldUmask = PHP_OS_FAMILY !== 'Windows' ? umask(0077) : null;
        try {
            $gen = Process::run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', $privateKeyPath]);
            if (! $gen->successful()) {
                throw new RuntimeException('Failed to generate Ed25519 private key: '.trim($gen->errorOutput()));
            }
            $this->protectPrivateKeyPermissions($privateKeyPath);
        } finally {
            if ($oldUmask !== null) {
                umask($oldUmask);
            }
        }

        $pub = Process::run(['openssl', 'pkey', '-in', $privateKeyPath, '-pubout', '-out', $publicKeyPath]);
        if (! $pub->successful()) {
            throw new RuntimeException('Failed to derive Ed25519 public key: '.trim($pub->errorOutput()));
        }
    }

    /**
     * Return a signed copy of `$scope` carrying `payload_version = 2`, `signer_public_key`,
     * and a detached 64-byte base64 Ed25519 `signature`.
     *
     * @param  array<string, mixed>  $scope
     * @return array<string, mixed>
     */
    public function signScope(array $scope, string $privateKeyPath): array
    {
        $fsRoots = is_array($scope['filesystem'] ?? null) ? array_values(array_map('strval', $scope['filesystem'])) : [];
        $this->assertPrivateKeyIsolated($privateKeyPath, $fsRoots);
        if (! is_file($privateKeyPath)) {
            throw new RuntimeException("Ed25519 private signing key not found at {$privateKeyPath}.");
        }

        $signed = $scope;
        $signed['payload_version'] = self::PAYLOAD_VERSION;
        $signed['signature_alg'] = self::SIGNATURE_ALG;
        $signed['signer_public_key'] = $this->rawPublicKeyBase64FromPrivate($privateKeyPath);
        unset($signed['signature']);

        $payloadBytes = $this->canonicalSigningBytes($signed);

        $tmpDir = sys_get_temp_dir();
        $payloadFile = tempnam($tmpDir, 'aegis-scope-payload-');
        $sigFile = tempnam($tmpDir, 'aegis-scope-sig-');
        if ($payloadFile === false || $sigFile === false) {
            throw new RuntimeException('Failed to allocate temporary files for Ed25519 scope signing.');
        }

        try {
            file_put_contents($payloadFile, $payloadBytes);
            $result = Process::run([
                'openssl', 'pkeyutl', '-sign',
                '-inkey', $privateKeyPath,
                '-rawin',
                '-in', $payloadFile,
                '-out', $sigFile,
            ]);
            if (! $result->successful()) {
                throw new RuntimeException('Ed25519 scope signing failed: '.trim($result->errorOutput()));
            }
            $rawSig = file_get_contents($sigFile);
            if ($rawSig === false || strlen($rawSig) !== 64) {
                throw new RuntimeException('Ed25519 signer did not produce a 64-byte signature.');
            }
            $signed['signature'] = base64_encode($rawSig);

            return $signed;
        } finally {
            @unlink($payloadFile);
            @unlink($sigFile);
        }
    }

    /**
     * Verify a signed scope record against an Ed25519 SPKI PEM public key.
     *
     * @param  array<string, mixed>  $signedScope
     */
    public function verifyScope(array $signedScope, string $publicKeyPath): bool
    {
        if (! is_file($publicKeyPath)) {
            return false;
        }
        if (($signedScope['signature_alg'] ?? null) !== self::SIGNATURE_ALG) {
            return false;
        }
        $sigB64 = $signedScope['signature'] ?? null;
        if (! is_string($sigB64) || $sigB64 === '') {
            return false;
        }
        $rawSig = base64_decode($sigB64, true);
        if ($rawSig === false || strlen($rawSig) !== 64) {
            return false;
        }

        $anchorPubB64 = $this->rawPublicKeyBase64FromPublic($publicKeyPath);
        if (isset($signedScope['signer_public_key']) && ! hash_equals($anchorPubB64, (string) $signedScope['signer_public_key'])) {
            return false;
        }

        $window = $signedScope['window'] ?? null;
        if (is_array($window)) {
            $now = now()->utc();
            $fromRaw = $window['from_at'] ?? $window['from'] ?? null;
            $toRaw = $window['to'] ?? null;
            try {
                if (is_string($fromRaw) && $fromRaw !== '' && $now->lt(CarbonImmutable::parse($fromRaw)->utc())) {
                    return false;
                }
                if (is_string($toRaw) && $toRaw !== '' && $now->gt(CarbonImmutable::parse($toRaw)->utc())) {
                    return false;
                }
            } catch (\Throwable) {
                return false;
            }
        }

        $payloadBytes = $this->canonicalSigningBytes($signedScope);
        $tmpDir = sys_get_temp_dir();
        $payloadFile = tempnam($tmpDir, 'aegis-scope-verify-');
        $sigFile = tempnam($tmpDir, 'aegis-scope-vsig-');
        if ($payloadFile === false || $sigFile === false) {
            return false;
        }

        try {
            file_put_contents($payloadFile, $payloadBytes);
            file_put_contents($sigFile, $rawSig);
            $result = Process::run([
                'openssl', 'pkeyutl', '-verify',
                '-pubin', '-inkey', $publicKeyPath,
                '-rawin',
                '-in', $payloadFile,
                '-sigfile', $sigFile,
            ]);

            return $result->successful();
        } finally {
            @unlink($payloadFile);
            @unlink($sigFile);
        }
    }

    /**
     * Produce the exact canonical JSON bytes that `harness.policy.scope._payload_bytes()` signs.
     *
     * @param  array<string, mixed>  $scope
     */
    public function canonicalSigningBytes(array $scope): string
    {
        $window = $scope['window'] ?? [];
        $fromAt = $window['from_at'] ?? $window['from'] ?? '';
        $to = $window['to'] ?? '';

        $networks = [];
        foreach (($scope['networks'] ?? []) as $net) {
            $ports = $net['ports'] ?? null;
            if (is_array($ports)) {
                $ports = array_values(array_unique(array_map('intval', $ports)));
                sort($ports);
            }
            $networks[] = [
                'cidr' => (string) ($net['cidr'] ?? ''),
                'include' => array_values(array_map('strval', $net['include'] ?? [])),
                'ports' => $ports,
            ];
        }

        $aliases = $scope['aliases'] ?? [];
        if (is_array($aliases)) {
            foreach (array_keys($aliases) as $aliasKey) {
                if (ctype_digit((string) $aliasKey)) {
                    throw new RuntimeException("All-digit scope alias '{$aliasKey}' is forbidden (PHP/Python key ordering mismatch).");
                }
            }
            ksort($aliases, SORT_STRING);
        }

        $payload = [
            'aliases' => $aliases === [] ? (object) [] : $aliases,
            'authorized_by' => (string) ($scope['authorized_by'] ?? ''),
            'dry_run' => (bool) ($scope['dry_run'] ?? false),
            'filesystem' => array_values(array_map('strval', $scope['filesystem'] ?? [])),
            'networks' => $networks,
            'notes' => (string) ($scope['notes'] ?? ''),
            'payload_version' => (int) ($scope['payload_version'] ?? self::PAYLOAD_VERSION),
            'scope_id' => (string) ($scope['scope_id'] ?? ''),
            'signature_alg' => (string) ($scope['signature_alg'] ?? self::SIGNATURE_ALG),
            'signer_public_key' => $scope['signer_public_key'] ?? null,
            'window' => [
                'from_at' => (string) $fromAt,
                'to' => (string) $to,
            ],
        ];

        $sorted = $this->sortKeysRecursive($payload);
        $json = json_encode($sorted, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($json === false) {
            throw new RuntimeException('Failed to serialize canonical scope signing payload.');
        }

        return $json;
    }

    /**
     * Refuse any private key located inside the public web root (OWN-03).
     */
    public function assertPrivateKeyOutsideWebRoot(string $privateKeyPath): void
    {
        $this->assertPrivateKeyIsolated($privateKeyPath);
    }

    /**
     * Refuse any private key located inside public/, harness/, scope/runs dirs, or allowed filesystem roots (OWN-03).
     *
     * @param  list<string>  $extraForbiddenRoots
     */
    public function assertPrivateKeyIsolated(string $privateKeyPath, array $extraForbiddenRoots = []): void
    {
        $normKey = $this->normalizePath($privateKeyPath);
        $forbiddenRoots = array_merge(
            [
                public_path(),
                (string) config('agent.harness.root', ''),
                (string) config('agent.harness.runs_dir', ''),
                (string) config('agent.harness.user_scopes_dir', ''),
            ],
            is_array(config('agent.ownership.allowed_log_roots')) ? config('agent.ownership.allowed_log_roots') : [],
            $extraForbiddenRoots,
        );

        foreach ($forbiddenRoots as $root) {
            if (! is_string($root) || trim($root) === '') {
                continue;
            }
            $normRoot = rtrim($this->normalizePath($root), '/').'/';
            $isInside = PHP_OS_FAMILY === 'Windows'
                ? str_starts_with(strtolower($normKey), strtolower($normRoot))
                : str_starts_with($normKey, $normRoot);

            if ($isInside) {
                throw new RuntimeException('Ed25519 private signing key MUST NOT be stored inside web root or harness-accessible paths (OWN-03).');
            }
        }
    }

    private function protectPrivateKeyPermissions(string $privateKeyPath): void
    {
        if (PHP_OS_FAMILY !== 'Windows') {
            @chmod($privateKeyPath, 0600);

            return;
        }

        $username = getenv('USERNAME') ?: get_current_user();
        if (is_string($username) && $username !== '') {
            $acl = Process::run(['icacls', $privateKeyPath, '/inheritance:r', '/grant:r', "{$username}:(R,W)"]);
            if (! $acl->successful()) {
                throw new RuntimeException('Failed to restrict Windows ACL on Ed25519 private key: '.trim($acl->errorOutput()));
            }
        }
    }

    private function normalizePath(string $path): string
    {
        // Resolve the nearest existing ancestor and re-append the missing tail, so a path under a
        // directory that does not exist yet is spelled the same way as its existing root
        // (Windows 8.3 short names, symlinks).
        $path = self::collapseDotSegments(str_replace('\\', '/', $path));
        $tail = [];
        $current = $path;
        while (($resolved = realpath($current)) === false) {
            $parent = dirname($current);
            if ($parent === $current) {
                return $path;
            }
            array_unshift($tail, basename($current));
            $current = $parent;
        }

        $resolved = rtrim(str_replace('\\', '/', $resolved), '/');

        return $tail === [] ? $resolved : $resolved.'/'.implode('/', $tail);
    }

    /**
     * Resolve "." and ".." lexically, so a tail under a directory that does not exist yet cannot
     * climb out of it ("<root>/missing/../public/key" is "<root>/public/key").
     */
    private static function collapseDotSegments(string $path): string
    {
        $prefix = '';
        if (str_starts_with($path, '//')) {
            // UNC share (\\server\share): keep the double slash.
            $prefix = '//';
            $path = ltrim($path, '/');
        } elseif (preg_match('#^([A-Za-z]:)?/+#', $path, $m) === 1) {
            $prefix = ($m[1] ?? '').'/';
            $path = substr($path, strlen($m[0]));
        } elseif (preg_match('#^[A-Za-z]:#', $path, $m) === 1) {
            $prefix = $m[0];
            $path = substr($path, 2);
        }

        $parts = [];
        foreach (explode('/', $path) as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }
            if ($segment === '..') {
                if ($parts !== [] && end($parts) !== '..') {
                    array_pop($parts);
                } elseif ($prefix === '') {
                    $parts[] = '..';
                }

                continue;
            }
            $parts[] = $segment;
        }

        return $prefix.implode('/', $parts);
    }

    private function rawPublicKeyBase64FromPrivate(string $privateKeyPath): string
    {
        $res = Process::run(['openssl', 'pkey', '-in', $privateKeyPath, '-pubout', '-outform', 'DER']);
        if (! $res->successful()) {
            throw new RuntimeException('Failed to derive public key from private key: '.trim($res->errorOutput()));
        }

        return $this->extractRawEd25519FromSpkiDer($res->output());
    }

    private function rawPublicKeyBase64FromPublic(string $publicKeyPath): string
    {
        $res = Process::run(['openssl', 'pkey', '-pubin', '-in', $publicKeyPath, '-outform', 'DER']);
        if (! $res->successful()) {
            throw new RuntimeException('Failed to read public key: '.trim($res->errorOutput()));
        }

        return $this->extractRawEd25519FromSpkiDer($res->output());
    }

    private function extractRawEd25519FromSpkiDer(string $der): string
    {
        $expectedPrefix = hex2bin(self::ED25519_SPKI_PREFIX_HEX);
        if ($expectedPrefix === false || strlen($der) !== 44 || ! str_starts_with($der, $expectedPrefix)) {
            throw new RuntimeException('Unexpected DER output: public key is not a valid RFC 8410 Ed25519 SPKI key.');
        }

        return base64_encode(substr($der, 12, 32));
    }

    private function sortKeysRecursive(mixed $value): mixed
    {
        if (! is_array($value)) {
            return $value;
        }
        if (array_is_list($value)) {
            return array_map(fn ($item) => $this->sortKeysRecursive($item), $value);
        }
        ksort($value, SORT_STRING);
        foreach ($value as $k => $v) {
            $value[$k] = $this->sortKeysRecursive($v);
        }

        return $value;
    }
}
