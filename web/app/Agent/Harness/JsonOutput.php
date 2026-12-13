<?php

namespace App\Agent\Harness;

/**
 * Reads the JSON document a harness subprocess printed, without guessing from the first `{`
 * to the last `}` of arbitrary text (which breaks on logs, banners or braces inside strings).
 */
final class JsonOutput
{
    /**
     * @return array<string, mixed>|null
     */
    public static function parseObject(string $output): ?array
    {
        $trimmed = trim($output);
        if ($trimmed === '') {
            return null;
        }

        $whole = json_decode($trimmed, true);
        if (is_array($whole) && ! array_is_list($whole)) {
            return $whole;
        }

        $lines = preg_split('/\R/', $trimmed) ?: [];

        // A compact one-line document (last such line wins).
        for ($i = count($lines) - 1; $i >= 0; $i--) {
            $line = trim($lines[$i]);
            if ($line !== '' && $line[0] === '{') {
                $decoded = json_decode($line, true);
                if (is_array($decoded) && ! array_is_list($decoded)) {
                    return $decoded;
                }
            }
        }

        // A pretty-printed document: a line that is exactly `{`, through to the end of the output.
        for ($i = count($lines) - 1; $i >= 0; $i--) {
            if (rtrim($lines[$i]) === '{') {
                $decoded = json_decode(implode("\n", array_slice($lines, $i)), true);
                if (is_array($decoded) && ! array_is_list($decoded)) {
                    return $decoded;
                }
            }
        }

        return null;
    }

    private const IPV6_PATTERN = '~'
        .'\[(?=[^\]]*:[^\]]*:)[0-9a-fA-F:.]+(?:%[0-9a-zA-Z._-]+)?\](?::\d+)?'
        .'|(?<![\w:.])(?:'
        .'(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}'
        .'|(?:[0-9a-fA-F]{1,4}:){6}\d{1,3}(?:\.\d{1,3}){3}'
        .'|(?:[0-9a-fA-F]{1,4}:){1,7}:(?:(?:[0-9a-fA-F]{1,4}:){0,5}(?:[0-9a-fA-F]{1,4}|\d{1,3}(?:\.\d{1,3}){3}))?'
        .'|::(?:[0-9a-fA-F]{1,4}:){0,5}(?:[0-9a-fA-F]{1,4}|\d{1,3}(?:\.\d{1,3}){3})'
        .')(?:%[0-9a-zA-Z._-]+)?(?![\w.])(?!(?::[0-9a-fA-F:.]))'
        .'~';

    /**
     * Strip internal URLs, addresses, filesystem paths and tracebacks from text that will be stored
     * or shown to an operator (M-9).
     */
    public static function sanitize(string $text, int $limit = 500, string $urlReplacement = '[url]'): string
    {
        $text = preg_replace('/Traceback \(most recent call last\):.*/s', '[traceback removed]', $text) ?? $text;
        $text = preg_replace('#https?://\S+#i', $urlReplacement, $text) ?? $text;
        $text = preg_replace(self::IPV6_PATTERN, '[address]', $text) ?? $text;
        $text = preg_replace('/\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b/', '[address]', $text) ?? $text;
        $text = preg_replace('#(?:[A-Za-z]:[\\\\/](?:[\w.\-]+(?: [\w.\-]+)*[\\\\/])*[\w.\-]+|[\\\\/](?:[\w.\-]+(?: [\w.\-]+)*[\\\\/])+[\w.\-]+)#', '[path]', $text) ?? $text;
        $text = trim(preg_replace('/\s+/', ' ', $text) ?? $text);

        return mb_substr($text, 0, $limit);
    }
}
