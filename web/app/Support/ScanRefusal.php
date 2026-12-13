<?php

namespace App\Support;

/**
 * The team's OWN-04 refusals (App\Agent\Tools\RunInvestigationTool) in plain Indonesian, with
 * where to fix them: a scan was refused because the target is not a verified server of the
 * owner's. Anything else returns null and is shown as it is.
 */
final class ScanRefusal
{
    /** @return array{alias: string, text: string, action: string, url: string}|null */
    public static function from(?string $message): ?array
    {
        if ($message === null || $message === '') {
            return null;
        }

        if (preg_match('/Server `([^`]+)` is unverified \(status: (\w+)\)/', $message, $m)) {
            $why = match ($m[2]) {
                'pending' => 'masih menunggu bukti kepemilikan',
                'expired' => 'verifikasinya sudah kedaluwarsa',
                default => 'belum diverifikasi',
            };

            return [
                'alias' => $m[1],
                'text' => "Server {$m[1]} {$why}, jadi AEGIS hanya boleh membaca log-nya dan tidak boleh memindainya. Verifikasi dulu bahwa server ini milikmu, lalu jalankan lagi.",
                'action' => 'Verifikasi '.$m[1],
                'url' => route('servers.index', ['verifikasi' => $m[1]]),
            ];
        }

        if (preg_match('/Target `([^`]+)` does not belong to a verified server/', $message, $m)) {
            return [
                'alias' => $m[1],
                'text' => "{$m[1]} bukan server terverifikasi di akunmu, jadi AEGIS tidak boleh memindainya. Daftarkan dan verifikasi server itu dulu.",
                'action' => 'Buka Server dan log',
                'url' => route('servers.index'),
            ];
        }

        return null;
    }
}
