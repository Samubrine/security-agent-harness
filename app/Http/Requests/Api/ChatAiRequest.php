<?php

namespace App\Http\Requests\Api;

use App\Services\Chat\ChatService;
use Illuminate\Foundation\Http\FormRequest;

class ChatAiRequest extends FormRequest
{
    public function authorize(): bool
    {
        // auth:sanctum guards the route; ownership of session_id is checked by the controller.
        return true;
    }

    /**
     * @return array<string, list<string>>
     */
    public function rules(): array
    {
        return [
            'prompt' => ['required', 'string', 'max:'.ChatService::MAX_PROMPT_CHARS],
            'session_id' => ['nullable', 'integer'],
        ];
    }
}
