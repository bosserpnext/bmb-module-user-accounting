<?php

declare(strict_types=1);

namespace Bmb\Modules\User\Accounting\CPU\Harness;

use Bmb\Modules\User\CPU\Port\Identity\CredentialVerifierPort;
use Bmb\Modules\User\Accounting\Integration\WordPress\NativeLoginCorridorMonitor;

/**
 * Vérificateur d'identifiants WordPress sans effet de bord de session.
 *
 * Avant `wp_authenticate()`, l'état de verrouillage Loginizer (IP whitelistée,
 * blacklistée, utilisateur bloqué, extended lockout) est consulté en lecture
 * seule. `wp_authenticate()` valide ensuite le couple identifiant/mot de passe
 * SANS émettre de cookie, sous le marqueur de corridor médiationné BOSS. Le
 * filtre `loginizer_user_redirect` (priorité 10003) est neutralisé le temps de
 * cet appel puis restauré : Loginizer ne peut ainsi ni rediriger brutalement
 * vers `wp-login.php` ni interrompre la requête par `die()`. Le second facteur
 * est ensuite traité par {@see LoginizerTwoFactorAdapter}.
 */
final class WordPressCredentialVerifier implements CredentialVerifierPort
{
    public function __construct(
        private readonly LoginizerSecurityStateAdapter $securityState = new LoginizerSecurityStateAdapter(),
    ) {
    }

    /**
     * @return array{ok:bool, user_id?:int, error_code?:string, error_message?:string, retries_left?:int|null}
     */
    public function verify(string $identifier, string $password): array
    {
        if (!function_exists('wp_authenticate') || trim($identifier) === '' || $password === '') {
            return ['ok' => false, 'error_code' => 'invalid_credentials'];
        }

        $state = $this->securityState->checkLoginAllowed($identifier);
        if (empty($state['allowed'])) {
            return [
                'ok' => false,
                'error_code' => (string) ($state['code'] ?? 'login_blocked'),
                'error_message' => (string) ($state['message'] ?? ''),
            ];
        }

        $redirectPriority = null;
        if (function_exists('has_filter') && function_exists('remove_filter') && function_exists('add_filter')) {
            $priority = has_filter('authenticate', 'loginizer_user_redirect');
            if ($priority !== false) {
                remove_filter('authenticate', 'loginizer_user_redirect', $priority);
                $redirectPriority = (int) $priority;
            }
        }

        NativeLoginCorridorMonitor::beginMediated();
        try {
            $user = wp_authenticate($identifier, $password);
        } finally {
            NativeLoginCorridorMonitor::endMediated();
            if ($redirectPriority !== null) {
                add_filter('authenticate', 'loginizer_user_redirect', $redirectPriority, 3);
            }
        }

        if (function_exists('is_wp_error') && is_wp_error($user)) {
            $code = method_exists($user, 'get_error_code')
                ? (string) $user->get_error_code()
                : 'invalid_credentials';
            $message = method_exists($user, 'get_error_message')
                ? (string) $user->get_error_message($code)
                : '';
            if ($message !== '') {
                $message = trim(function_exists('wp_strip_all_tags') ? wp_strip_all_tags($message) : strip_tags($message));
            }

            return [
                'ok' => false,
                'error_code' => $code,
                'error_message' => $message,
                'retries_left' => $this->securityState->retriesLeft(),
            ];
        }
        if (!isset($user->ID) || (int) $user->ID <= 0) {
            return ['ok' => false, 'error_code' => 'invalid_credentials'];
        }

        return [
            'ok' => true,
            'user_id' => (int) $user->ID,
            'retries_left' => null,
        ];
    }
}
