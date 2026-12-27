<?php

declare(strict_types=1);

namespace Bmb\Modules\User\Accounting\CPU\Harness;

use Bmb\Modules\User\CPU\Domain\Identity\RecoveryCodes;
use Bmb\Modules\User\CPU\Domain\Identity\TwoFactorMethod;
use Bmb\Modules\User\CPU\Port\Identity\TwoFactorVerifierPort;

/**
 * Adaptateur Loginizer Security : absorbe le second facteur sans dépendance vitale.
 *
 * Flag PROF-P2B (seam nommée, sans découpe) : l'émission de l'OTP e-mail
 * (sendEmailOtp) est une seam candidate — vague X, absorption Loginizer.
 * - Détecte la préférence `loginizer_user_settings` (`2fa_app`, `2fa_email`,
 *   `question`) en respectant l'applicabilité par rôle et la liste blanche IP.
 * - Prépare le défi dans le même format que Loginizer (`loginizer_user_token`)
 *   pour rester compatible avec ses propres vérifications.
 * - Vérifie le code TOTP applicatif, l'OTP e-mail, la question de sécurité ou
 *   un code de récupération (`2fa_emergency` Loginizer ou empreintes BOSS).
 * - En l'absence de Loginizer, `isAvailable()` retourne `false` et le pipeline
 *   retombe sur l'authentification classique (jamais d'erreur fatale).
 */
final class LoginizerTwoFactorAdapter implements TwoFactorVerifierPort
{
    public function __construct(
        private readonly LoginizerSecurityStateAdapter $securityState = new LoginizerSecurityStateAdapter(),
    ) {
    }

    public function isAvailable(): bool
    {
        return function_exists('loginizer_user_token')
            || defined('LOGINIZER_VERSION')
            || defined('LOGINIZER_PRO_VERSION')
            || function_exists('loginizer_load_plugin')
            || function_exists('loginizer_wp_authenticate');
    }

    public function methodForUser(int $userId): ?TwoFactorMethod
    {
        if ($userId <= 0 || !$this->isAvailable() || !function_exists('get_user_meta')) {
            return null;
        }
        $user = function_exists('get_user_by') ? get_user_by('id', $userId) : null;
        if (function_exists('loginizer_is_2fa_applicable') && !loginizer_is_2fa_applicable($user)) {
            return null;
        }
        if (function_exists('loginizer_is_whitelisted_2fa') && loginizer_is_whitelisted_2fa()) {
            return null;
        }

        $settings = get_user_meta($userId, 'loginizer_user_settings', true);
        $settings = is_array($settings) ? $settings : [];
        $pref = sanitize_key((string) ($settings['pref'] ?? ''));

        if ($pref === '2fa_app' && !empty($settings['app_enable'])) {
            return TwoFactorMethod::Totp;
        }
        if ($pref === '2fa_email' || (($pref === '' || $pref === 'none') && $this->isEmailForced())) {
            return TwoFactorMethod::EmailOtp;
        }
        if ($pref === 'question' && !empty($settings['question']) && !empty($settings['answer'])) {
            return TwoFactorMethod::SecurityQuestion;
        }

        return null;
    }

    /**
     * Crée le jeton de défi Loginizer et envoie l'OTP si la méthode est e-mail.
     */
    public function prepareChallenge(int $userId, TwoFactorMethod $method, bool $remember = false): bool
    {
        if ($userId <= 0 || !$this->isAvailable()) {
            return false;
        }
        $payload = ['rememberme' => $remember];
        if ($method === TwoFactorMethod::EmailOtp) {
            $otp = (string) (function_exists('wp_rand') ? wp_rand(100000, 999999) : random_int(100000, 999999));
            $payload['code'] = base64_encode($otp);
        }
        if (function_exists('loginizer_user_token')) {
            loginizer_user_token($userId, $payload);
        } elseif (function_exists('update_user_meta')) {
            update_user_meta($userId, 'loginizer_user_token', [
                'expires' => time() + 600,
                'rememberme' => $remember,
                'code' => $payload['code'] ?? '',
            ]);
        }

        if ($method === TwoFactorMethod::EmailOtp) {
            return $this->sendEmailOtp($userId, $payload['code']);
        }

        return true;
    }

    public function verify(int $userId, TwoFactorMethod $method, string $code, int $now): array
    {
        if ($userId <= 0 || !$this->isAvailable() || !function_exists('get_user_meta')) {
            return ['ok' => false, 'reason' => 'provider_unavailable'];
        }
        $state = $this->securityState->checkLoginAllowed();
        if (empty($state['allowed'])) {
            return ['ok' => false, 'reason' => (string) ($state['code'] ?? 'login_blocked')];
        }

        $tokenMeta = get_user_meta($userId, 'loginizer_user_token', true);
        if (!is_array($tokenMeta) || (int) ($tokenMeta['expires'] ?? 0) < $now) {
            return ['ok' => false, 'reason' => 'challenge_expired'];
        }

        $settings = get_user_meta($userId, 'loginizer_user_settings', true);
        $settings = is_array($settings) ? $settings : [];
        $code = trim($code);

        if ($method === TwoFactorMethod::Totp) {
            $app = function_exists('loginizer_2fa_app') ? loginizer_2fa_app($userId) : [];
            $expected = (string) ($app['2fa_otp'] ?? '');
            if ($expected !== '' && hash_equals($expected, $code)) {
                return $this->consumed($userId);
            }

            $emergency = array_values(array_filter((array) ($settings['2fa_emergency'] ?? []), 'is_scalar'));
            $emergencyStrings = array_map('strval', $emergency);
            if ($code !== '' && in_array($code, $emergencyStrings, true)) {
                $remainingPlain = array_values(array_diff($emergencyStrings, [$code]));
                $settings['2fa_emergency'] = $remainingPlain === []
                    ? []
                    : array_combine($remainingPlain, $remainingPlain);
                update_user_meta($userId, 'loginizer_user_settings', $settings);

                return $this->consumed($userId, array_map(
                    static fn (string $plain): string => RecoveryCodes::hashCode($plain),
                    $remainingPlain,
                ));
            }

            $storedHashes = array_values(array_filter((array) ($settings['bosserpnext_recovery_hashes'] ?? []), 'is_string'));
            $match = RecoveryCodes::matchIndex($code, $storedHashes, $this->pepper());
            if ($match !== null) {
                unset($storedHashes[$match]);
                $settings['bosserpnext_recovery_hashes'] = array_values($storedHashes);
                update_user_meta($userId, 'loginizer_user_settings', $settings);

                return $this->consumed($userId, $settings['bosserpnext_recovery_hashes']);
            }

            $this->securityState->recordTwoFactorFailure($userId, $method);

            return ['ok' => false, 'reason' => 'invalid_code'];
        }

        if ($method === TwoFactorMethod::EmailOtp) {
            $expected = base64_decode((string) ($tokenMeta['code'] ?? ''), true);
            if ($expected !== false && $code !== '' && hash_equals($expected, $code)) {
                return $this->consumed($userId);
            }

            $this->securityState->recordTwoFactorFailure($userId, $method);

            return ['ok' => false, 'reason' => 'invalid_code'];
        }

        $expected = base64_decode((string) ($settings['answer'] ?? ''), true);
        if ($expected !== false && $code !== '' && hash_equals($expected, $code)) {
            return $this->consumed($userId);
        }

        $this->securityState->recordTwoFactorFailure($userId, $method);

        return ['ok' => false, 'reason' => 'invalid_code'];
    }

    /**
     * Contexte unifié consommé par le résolveur de contexte 2FA du Host.
     *
     * @return array{available:bool, enabled:bool, method:?string, provider:string, has_recovery_codes:bool, question:?string}
     */
    public function contextForUser(int $userId): array
    {
        $method = $this->methodForUser($userId);
        $settings = $userId > 0 && function_exists('get_user_meta')
            ? get_user_meta($userId, 'loginizer_user_settings', true)
            : [];
        $settings = is_array($settings) ? $settings : [];
        $emergency = array_filter((array) ($settings['2fa_emergency'] ?? []), 'is_scalar');
        $hashes = array_filter((array) ($settings['bosserpnext_recovery_hashes'] ?? []), 'is_string');

        return [
            'available' => $this->isAvailable(),
            'enabled' => $method !== null,
            'method' => $method?->value,
            'provider' => 'Loginizer',
            'has_recovery_codes' => $emergency !== [] || $hashes !== [],
            'question' => $method === TwoFactorMethod::SecurityQuestion
                ? sanitize_text_field((string) ($settings['question'] ?? ''))
                : null,
        ];
    }

    private function isEmailForced(): bool
    {
        global $loginizer;

        return is_array($loginizer) && !empty($loginizer['2fa_email_force']);
    }

    /**
     * @param list<string> $remainingRecoveryHashes
     * @return array{ok:true, remaining_recovery_hashes:list<string>}
     */
    private function consumed(int $userId, array $remainingRecoveryHashes = []): array
    {
        if (function_exists('delete_user_meta')) {
            delete_user_meta($userId, 'loginizer_user_token');
        }
        if (function_exists('delete_transient')) {
            delete_transient('loginizer_2fa_' . $userId);
        }
        // La notification de succès (`loginizer_login_success`, statistiques et
        // e-mail de connexion) est portée par le hook natif `wp_login` émis une
        // seule fois lors de l'ouverture finale de la session BOSS.

        return ['ok' => true, 'remaining_recovery_hashes' => $remainingRecoveryHashes];
    }

    private function sendEmailOtp(int $userId, string $encodedOtp): bool
    {
        if (!function_exists('wp_mail') || !function_exists('get_userdata')) {
            return false;
        }
        $otp = (string) base64_decode($encodedOtp, true);
        $user = get_userdata($userId);
        if (!is_object($user) || empty($user->user_email)) {
            return false;
        }

        global $loginizer;
        $vars = [
            'email' => (string) $user->user_email,
            'otp' => $otp,
            'site_name' => function_exists('get_bloginfo') ? (string) get_bloginfo('name') : 'BOSS',
            'site_url' => function_exists('get_site_url') ? (string) get_site_url() : '',
            'display_name' => (string) ($user->display_name ?? ''),
            'user_login' => (string) ($user->user_login ?? ''),
            'first_name' => (string) ($user->first_name ?? ''),
            'last_name' => (string) ($user->last_name ?? ''),
        ];
        if (is_array($loginizer) && function_exists('lz_lang_vars_name')) {
            $subject = (string) lz_lang_vars_name($loginizer['2fa_email_sub'] ?? '', $vars);
            $message = (string) lz_lang_vars_name($loginizer['2fa_email_msg'] ?? '', $vars);
        } else {
            $subject = 'Votre code de connexion BOSS';
            $message = 'Votre code de vérification est : ' . $otp;
        }
        if ($subject === '') {
            $subject = 'Votre code de connexion BOSS';
        }
        if ($message === '') {
            $message = 'Votre code de vérification est : ' . $otp;
        }
        $headers = !empty($loginizer['2fa_email_html']) ? ['Content-Type: text/html; charset=UTF-8'] : [];

        return (bool) wp_mail((string) $user->user_email, $subject, $message, $headers);
    }

    private function pepper(): string
    {
        return function_exists('wp_salt') ? wp_salt('auth') : '';
    }
}
