<?php

namespace App\Http\Controllers;

use App\Support\Audit;
use App\Support\LlmProfiles;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;

/** Pengaturan, Model AI (#46): the owner's choice of Local Ollama, Senopati or BYOK. */
class LlmSettingsController extends Controller
{
    public function update(Request $request): RedirectResponse
    {
        $user = $request->user();
        $request->validateWithBag('updateLlm', [
            'llm_profile' => ['required', 'string', Rule::in(array_keys(array_filter(LlmProfiles::all(), fn ($p) => $p['available'])))],
        ], [
            'llm_profile.in' => 'Model ini belum diatur di server AEGIS, jadi belum bisa dipilih.',
        ]);

        $from = LlmProfiles::currentKey($user);
        $to = (string) $request->input('llm_profile');

        // Local to remote sends prompts off this machine: a looser bound, so the password again (UI-07, GOV-09).
        if (! LlmProfiles::remote($from) && LlmProfiles::remote($to)) {
            $request->validateWithBag('updateLlm', [
                'current_password' => ['required', 'current_password'],
            ], [
                'current_password.required' => 'Tulis passwordmu untuk mengirim data ke server AI di luar mesin ini.',
            ]);
        }

        $user->forceFill(['llm_profile' => $to])->save();
        if ($from !== $to) {
            // AUD-01: a governance setting change. Profile names only, never an endpoint or key.
            Audit::record('governance.llm_profile.updated', $user->id, 'user', $user, [
                'from' => $from,
                'to' => $to,
                'remote' => LlmProfiles::remote($to),
            ]);
        }

        return redirect()->to(route('profile.edit').'#model-ai')->with('status', 'llm-updated');
    }
}
