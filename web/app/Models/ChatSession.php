<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

class ChatSession extends Model
{
    use HasFactory;

    /** How the agent behaves in a chat: label and one-line description. */
    public const MODES = [
        'autonomous_investigation' => ['Autonomous investigation', 'Runs investigations and lookups on its own, then chains follow-ups.'],
        'guided_secops_copilot' => ['Guided copilot', 'Explains security terms in plain language as it works. Good for learning.'],
        'strict_compliance_audit' => ['Compliance audit', 'Formal and conservative; labels anything unverified and maps issues to CWE.'],
        'triage_and_containment' => ['Triage & containment', 'Prioritises what is urgent or exploited in the wild, with first containment steps.'],
    ];

    /**
     * The attributes that are mass assignable.
     *
     * @var array<int, string>
     */
    protected $fillable = [
        'user_id',
        'title',
        'session_uuid',
        'status',
        'agent_mode',
    ];

    /**
     * Get the user that owns the chat session.
     *
     * @return BelongsTo<User, ChatSession>
     */
    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    /**
     * Get the messages associated with the chat session.
     *
     * @return HasMany<ChatMessage>
     */
    public function chatMessages(): HasMany
    {
        return $this->hasMany(ChatMessage::class);
    }
}
