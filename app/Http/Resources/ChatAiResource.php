<?php

namespace App\Http\Resources;

use App\Services\Chat\ChatTurn;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;

/**
 * @property ChatTurn $resource
 */
class ChatAiResource extends JsonResource
{
    /**
     * @return array<string, mixed>
     */
    public function toArray(Request $request): array
    {
        return [
            'session_id' => $this->resource->session->id,
            'model_used' => $this->resource->answer->model_used,
            'prompt' => $this->resource->prompt->content,
            'ai_response' => $this->resource->answer->content,
            'timestamp' => $this->resource->answer->created_at->toIso8601String(),
        ];
    }

    /**
     * @return array<string, string>
     */
    public function with(Request $request): array
    {
        return ['status' => 'success'];
    }
}
