<?php

declare(strict_types=1);

namespace Bmb\Modules\User\Accounting\CPU\Harness;

use Bmb\Modules\User\CPU\Port\Identity\LoginProtectionPort;
use Bmb\Modules\User\CPU\Domain\Identity\TwoFactorMethod;
use Bmb\Modules\User\Accounting\Integration\WordPress\NativeLoginCorridorMonitor;

/**
 * Lecture en temps réel de l'état de protection Loginizer / Loginizer Pro.
 *
 * Aucune option n'est modifiée et aucun écran wp-admin n'est réécrit : cet
 * adaptateur consulte les fonctions et le global `$loginizer` alimentés par
 * Loginizer au chargement du plugin (IP whitelist/blacklist, liste blanche 2FA,
 * compteur d'échecs `loginizer_logs`, extended lockouts et codes d'erreur).
 */
final class LoginizerSecurityStateAdapter implements LoginProtectionPort
{
    public function __construct(
        private readonly NativeLoginCorridorMonitor $corridorMonitor = new NativeLoginCorridorMonitor(),
    ) {
    }

    /**
     * @return array{present:bool, pro_present:bool, version:?string, pro_version:?string, brute_force_enabled:bool}
     */
    public function dependencyStatus(): array
    {
        $present = $this->isAvailable();
        $proPresent = defined('LOGINIZER_PRO_VERSION')
            || (function_exists('get_option') && (string) get_option('loginizer_pro_version', '') !== '');

        global $loginizer;

        return [
            'present' => $present,
            'pro_present' => $proPresent,
            'version' => defined('LOGINIZER_VERSION')
                ? (string) constant('LOGINIZER_VERSION')
                : $this->optionString('loginizer_version'),
            'pro_version' => defined('LOGINIZER_PRO_VERSION')
                ? (string) constant('LOGINIZER_PRO_VERSION')
                : $this->optionString('loginizer_pro_version'),
            'brute_force_enabled' => $present && (!is_array($loginizer) || empty($loginizer['disable_brute'])),
        ];
    }

    /**
     * Vérifie l'état de verrouillage/IP avant la comparaison du mot de passe,
     * dans l'ordre exact de `loginizer_wp_authenticate()`.
     *
     * @return array{allowed:bool, whitelisted:bool, code?:string, message?:string}
     */
    public function checkLoginAllowed(string $identifier = ''): array
    {
        global $loginizer, $lz_error;

        if (!$this->dependencyStatus()['brute_force_enabled']) {
            return ['allowed' => true, 'whitelisted' => false];
        }
        $loginizer = is_array($loginizer) ? $loginizer : [];

        if (function_exists('loginizer_is_whitelisted') && loginizer_is_whitelisted()) {
            $loginizer['ip_is_whitelisted'] = 1;

            return ['allowed' => true, 'whitelisted' => true];
        }

        if (!empty($loginizer['trusted_ips'])) {
            return [
                'allowed' => false,
                'whitelisted' => false,
                'code' => 'ip_blacklisted',
                'message' => $this->cleanMessage(
                    $lz_error['trusted_ip'] ?? ($loginizer['msg']['trusted_ip'] ?? null),
                    'login_ip_blacklisted',
                ),
            ];
        }

        if (function_exists('loginizer_is_blacklisted') && loginizer_is_blacklisted()) {
            return [
                'allowed' => false,
                'whitelisted' => false,
                'code' => 'ip_blacklisted',
                'message' => $this->cleanMessage(
                    $lz_error['ip_blacklisted'] ?? ($loginizer['msg']['ip_blacklisted'] ?? null),
                    'login_ip_blacklisted',
                ),
            ];
        }

        $identifier = trim($identifier);
        if ($identifier !== ''
            && function_exists('loginizer_user_blacklisted')
            && loginizer_user_blacklisted($identifier)
        ) {
            return [
                'allowed' => false,
                'whitelisted' => false,
                'code' => 'user_blacklisted',
                'message' => $this->cleanMessage(
                    $lz_error['user_blacklisted'] ?? ($loginizer['msg']['user_blacklisted'] ?? null),
                    'login_user_blacklisted',
                ),
            ];
        }

        if (function_exists('loginizer_can_login') && !loginizer_can_login()) {
            return [
                'allowed' => false,
                'whitelisted' => false,
                'code' => 'ip_blocked',
                'message' => $this->cleanMessage($lz_error['ip_blocked'] ?? null, 'login_rate_limited'),
            ];
        }

        return ['allowed' => true, 'whitelisted' => false];
    }

    /**
     * Nombre de tentatives restantes avant verrouillage, si calculé par Loginizer.
     */
    public function retriesLeft(): ?int
    {
        global $loginizer;

        return is_array($loginizer) && isset($loginizer['retries_left'])
            ? max(0, (int) $loginizer['retries_left'])
            : null;
    }

    /**
     * Comptabilise un échec de second facteur dans le anti-brute-force
     * Loginizer (`loginizer_login_failed(..., 1)`), sauf IP whitelistée.
     */
    public function recordTwoFactorFailure(int $userId, TwoFactorMethod $method): void
    {
        if ($userId <= 0 || !function_exists('loginizer_login_failed') || !function_exists('get_user_by')) {
            return;
        }
        if ($this->checkLoginAllowed()['whitelisted']) {
            return;
        }
        $user = get_user_by('id', $userId);
        $login = is_object($user) && isset($user->user_login) ? (string) $user->user_login : '';
        if ($login === '') {
            return;
        }
        loginizer_login_failed($login . ' | 2FA-' . $method->value, '1');
    }

    /**
     * Traduit un code d'erreur `WP_Error` de Loginizer en clé de message BOSS
     * compréhensible pour les formulaires publics.
     */
    public function messageKeyForErrorCode(string $code): string
    {
        return match ($code) {
            'ip_blacklisted', 'trusted_ip_blacklisted' => 'login_ip_blacklisted',
            'user_blacklisted' => 'login_user_blacklisted',
            'ip_blocked', 'too_many_requests', 'limit_login_attempts' => 'login_rate_limited',
            'loginizer_cap_login_error' => 'login_security_captcha_failed',
            'email_not_sent' => 'login_2fa_failed',
            default => 'login_invalid',
        };
    }

    public function boot(): void
    {
        $this->corridorMonitor->boot();
    }

    /**
     * @return array{two_factor_provider:string, native_login_corridor:array<string, mixed>}
     */
    public function healthDetails(): array
    {
        return [
            'two_factor_provider' => (new LoginizerTwoFactorAdapter($this))->isAvailable() ? 'loginizer' : 'none',
            'native_login_corridor' => $this->corridorMonitor->readModel(),
        ];
    }

    private function isAvailable(): bool
    {
        return (new LoginizerTwoFactorAdapter($this))->isAvailable();
    }

    private function optionString(string $key): ?string
    {
        if (!function_exists('get_option')) {
            return null;
        }
        $value = get_option($key, '');
        if (is_string($value) && trim($value) !== '') {
            return trim($value);
        }
        if (is_numeric($value)) {
            return (string) $value;
        }

        return null;
    }

    private function cleanMessage(mixed $raw, string $fallbackKey): string
    {
        if (is_string($raw) && trim($raw) !== '') {
            $clean = function_exists('wp_strip_all_tags') ? wp_strip_all_tags($raw) : strip_tags($raw);
            $clean = trim($clean);
            if ($clean !== '') {
                return $clean;
            }
        }

        return function_exists('bosserpnext_auth_message')
            ? bosserpnext_auth_message($fallbackKey)
            : $fallbackKey;
    }
}
