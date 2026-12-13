<?php

namespace App\Security;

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
     * Generate a PKCS8 Ed25519 private key and SPKI public key outside the web root.
     */
    public function generateKeypair(string $privateKeyPath, string $publicKeyPath): void
    {
        $this->assertPrivateKeyOutsideWebRoot($privateKeyPath);

        foreach ([dirname($privateKeyPath), dirname($publicKeyPath)] as $dir) {
            if (! is_dir($dir)) {
                mkdir($dir, 0700, true);
            }
        }

        $gen = Process::run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', $privateKeyPath]);
        if (! $gen->successful()) {
            throw new RuntimeException('Failed to generate Ed25519 private key: '.trim($gen->errorOutput()));
        }

        if (PHP_OS_FAMILY !== 'Windows') {
            @chmod($privateKeyPath, 0600);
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
        $this->assertPrivateKeyOutsideWebRoot($privateKeyPath);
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
            ksort($aliases);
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
        $publicRoot = realpath(public_path()) ?: public_path();
        $normPublic = rtrim(str_replace('\\', '/', $publicRoot), '/').'/';

        $resolved = realpath($privateKeyPath);
        if ($resolved === false) {
            $dir = realpath(dirname($privateKeyPath)) ?: dirname($privateKeyPath);
            $resolved = rtrim($dir, DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR.basename($privateKeyPath);
        }
        $normKey = str_replace('\\', '/', $resolved);

        $isInside = PHP_OS_FAMILY === 'Windows'
            ? str_starts_with(strtolower($normKey), strtolower($normPublic))
            : str_starts_with($normKey, $normPublic);

        if ($isInside) {
            throw new RuntimeException('Ed25519 private signing key MUST NOT be stored inside the web root (OWN-03).');
        }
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
        if (strlen($der) < 32) {
            throw new RuntimeException('Unexpected DER output when extracting Ed25519 public key.');
        }

        return base64_encode(substr($der, -32));
    }

    private function sortKeysRecursive(mixed $value): mixed
    {
        if (! is_array($value)) {
            return $value;
        }
        if (array_is_list($value)) {
            return array_map(fn ($item) => $this->sortKeysRecursive($item), $value);
        }
        ksort($value);
        foreach ($value as $k => $v) {
            $value[$k] = $this->sortKeysRecursive($v);
        }

        return $value;
    }
}
