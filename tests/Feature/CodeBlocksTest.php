<?php

namespace Tests\Feature;

use App\Support\CodeBlocks;
use Tests\TestCase;

class CodeBlocksTest extends TestCase
{
    public function test_it_returns_each_fenced_block_with_its_language_and_untouched_code(): void
    {
        $text = "Intro\r\n```PHP\r\nif (\$a) {\r\n    echo 1;\r\n}\r\n```\r\ntext `inline` text\n  ```c++\nint x;\n  ```\n```\nplain\n```";

        $this->assertSame([
            ['language' => 'php', 'code' => "if (\$a) {\n    echo 1;\n}"],
            ['language' => 'c++', 'code' => 'int x;'],
            ['language' => 'plaintext', 'code' => 'plain'],
        ], CodeBlocks::extract($text));
    }

    public function test_it_ignores_text_without_a_complete_block(): void
    {
        $this->assertSame([], CodeBlocks::extract('No code here, just `inline`.'));
        $this->assertSame([], CodeBlocks::extract("```php\nunclosed"));
        $this->assertSame([], CodeBlocks::extract("```php\n```"));
    }
}
