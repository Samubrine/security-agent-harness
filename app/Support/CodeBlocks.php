<?php

namespace App\Support;

/**
 * The fenced code blocks (```lang ... ```) of a Markdown answer. The code is returned as plain
 * text; escaping it is the job of whatever displays it.
 */
class CodeBlocks
{
    private const FENCE = '/^[ \t]*```[ \t]*([\w+#.-]*)[^\n]*\n(.*?)^[ \t]*```[ \t]*$/ms';

    /**
     * @return list<array{language: string, code: string}>
     */
    public static function extract(string $markdown): array
    {
        preg_match_all(self::FENCE, str_replace("\r\n", "\n", $markdown), $matches, PREG_SET_ORDER);

        $blocks = [];
        foreach ($matches as [, $language, $code]) {
            $code = rtrim($code, "\n");
            if (trim($code) !== '') {
                $blocks[] = ['language' => strtolower($language) ?: 'plaintext', 'code' => $code];
            }
        }

        return $blocks;
    }
}
