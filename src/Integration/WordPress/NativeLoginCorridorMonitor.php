<?php

declare(strict_types=1);

namespace Bmb\Modules\User\Accounting\Integration\WordPress;

/**
 * Fermeture et surveillance du corridor WordPress natif (`wp-login.php`).
 *
 * Flag PROF-P2B (seam nommée, sans découpe) : la collecte d'audit (option
 * gelée M1 AUDIT_OPTION) est une seam candidate — découpe audit, vague X.
 * Le seul corridor canonique de connexion BOSS est le formulaire médiationné
 * par le module User (modale TELET / `/account/login/`). Le statut exposé est
 * `closed` (`native_forms_disabled`) : toute tentative de POST direct
 * `log`/`pwd` sur `wp-login.php` sans marqueur de contexte BOSS est détectée,
 * comptabilisée (`blocked_requests`) et interceptée (HTTP 403 par le Host),
 * sans jamais appeler `wp_authenticate()` ni émettre de cookie de session.
 *
 * Les flux techniques sans session utilisateur (`action=postpass` pour les
 * articles protégés, Application Passwords / REST API / XML-RPC) ne passent pas
 * par ce POST de connexion et restent préservés. L'accès de secours à
 * `wp-admin` demeure assuré par le mécanisme Auto Login de Softaculous
 * (émission directe de cookie côté serveur, sans POST `wp-login.php`).
 *
 * Marqueur de contexte : les appels BOSS à `wp_authenticate()`, `wp_signon()`
 * et à l'émission finale `wp_login` encadrent leur exécution par
 * {@see beginMediated()} / {@see endMediated()}, ou exposent le filtre
 * d'authentification médiée du Host. Aucun mot de passe n'est jamais journalisé.
 */
final class NativeLoginCorridorMonitor
{
    /** @deprecated Le corridor n'est plus un simple repli observé. */
    public const STATUS_SET_ASIDE = 'set_aside';

    public const STATUS_CLOSED = 'closed';

    /** @deprecated Canal historique d'observation seule. */
    public const BYPASS_CHANNEL = 'legacy_native_bypass';

    public const CHANNEL_DISABLED = 'native_forms_disabled';

    public const CONTEXT_FILTER = 'bosserpnext/user_is_mediated_auth';

    public const BYPASS_DETECTED_ACTION = 'bosserpnext/user_native_login_bypass_detected';

    /** Identité gelée M1 : option persistante parvenue en base Lab (P2b, preuve probe). Purge code-side hors périmètre W8/D1 — la valeur reste intouchée. */
    public const AUDIT_OPTION = 'bosscore_user_native_corridor_audit';

    private static int $mediatedDepth = 0;

    /** @var array<string, true> Déduplication des événements par requête PHP. */
    private array $recordedThisRequest = [];

    /** Compteur incrémenté une seule fois par requête PHP ayant contourné BOSS. */
    private bool $requestCounted = false;

    public static function beginMediated(): void
    {
        self::$mediatedDepth++;
    }

    public static function endMediated(): void
    {
        self::$mediatedDepth = max(0, self::$mediatedDepth - 1);
    }

    public static function isMediated(): bool
    {
        if (self::$mediatedDepth > 0) {
            return true;
        }
        if (defined('BOSSERPNEXT_MEDIATED_AUTH') && constant('BOSSERPNEXT_MEDIATED_AUTH') === true) {
            return true;
        }
        if (function_exists('apply_filters')) {
            return apply_filters(self::CONTEXT_FILTER, false) === true;
        }

        return false;
    }

    /**
     * Branche les observateurs et l'intercepteur de POST natifs directs.
     * Aucun appel à `wp_authenticate()` n'est bloqué (Application Passwords,
     * REST API et XML-RPC restent fonctionnels) : seul le POST direct sur
     * `wp-login.php` est intercepté par le Host via `interceptUnmediatedLoginPost()`.
     */
    public function boot(): void
    {
        if (function_exists('add_action')) {
            add_action('login_init', [$this, 'observeLoginInit'], 2);
            add_action('wp_login', [$this, 'observeWpLogin'], 5, 2);
        }
        if (function_exists('add_filter')) {
            add_filter('authenticate', [$this, 'observeAuthenticate'], 9999, 3);
        }
    }

    public function observeLoginInit(): void
    {
        $this->interceptUnmediatedLoginPost();
    }

    /**
     * Indique si la requête courante est un POST direct de connexion sur
     * `wp-login.php` (`action` vide ou `login`, champs `log`/`pwd`), hors
     * contexte médiationné BOSS.
     */
    public function isUnmediatedNativeLoginPost(): bool
    {
        if (self::isMediated()) {
            return false;
        }
        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? ''));
        if ($method !== 'POST' || !isset($_POST['log']) || !isset($_POST['pwd'])) {
            return false;
        }
        $action = isset($_REQUEST['action']) && is_scalar($_REQUEST['action'])
            ? sanitize_key(wp_unslash((string) $_REQUEST['action']))
            : '';
        if ($action !== '' && $action !== 'login') {
            return false;
        }
        $script = str_replace('\\', '/', (string) ($_SERVER['SCRIPT_NAME'] ?? ''));
        if ($script !== '' && str_ends_with($script, '/wp-login.php')) {
            return true;
        }
        $uri = (string) ($_SERVER['REQUEST_URI'] ?? '');
        $path = (string) (parse_url($uri, PHP_URL_PATH) ?? '');

        return str_ends_with($path, '/wp-login.php');
    }

    /**
     * Détecte et comptabilise un POST natif direct. Retourne `true` lorsque le
     * Host doit refuser la requête (HTTP 403) avant tout traitement des
     * identifiants. Ne journalise jamais le mot de passe.
     */
    public function interceptUnmediatedLoginPost(): bool
    {
        if (!$this->isUnmediatedNativeLoginPost()) {
            return false;
        }
        $username = isset($_POST['log']) && is_scalar($_POST['log'])
            ? (string) wp_unslash((string) $_POST['log'])
            : '';
        $this->recordDetection('login_init_post_blocked', $username, 0, true);

        return true;
    }

    public function observeAuthenticate(mixed $user, string $username = '', string $password = ''): mixed
    {
        if ($username === '' || self::isMediated()) {
            return $user;
        }
        $this->recordDetection('authenticate', $username);

        return $user;
    }

    public function observeWpLogin(string $userLogin, mixed $user = null): void
    {
        if (self::isMediated()) {
            return;
        }
        $userId = is_object($user) && isset($user->ID) ? (int) $user->ID : 0;
        $this->recordDetection('wp_login', $userLogin, $userId);
    }

    private function recordDetection(string $event, string $username = '', int $userId = 0, bool $blocked = false): void
    {
        if (isset($this->recordedThisRequest[$event])) {
            return;
        }
        $this->recordedThisRequest[$event] = true;

        $audit = $this->readAudit();
        if (!$this->requestCounted) {
            $audit['detected_requests'] = (int) ($audit['detected_requests'] ?? 0) + 1;
            $this->requestCounted = true;
        }
        if ($blocked) {
            $audit['blocked_requests'] = (int) ($audit['blocked_requests'] ?? 0) + 1;
        }
        $audit['last_detected_at'] = gmdate('Y-m-d H:i:s');
        $audit['last_event'] = $event;

        $entry = [
            'event' => $event,
            'channel' => self::CHANNEL_DISABLED,
            'status' => self::STATUS_CLOSED,
            'blocked' => $blocked,
            'detected_at' => $audit['last_detected_at'],
            'user_login' => function_exists('sanitize_user')
                ? sanitize_user($username, true)
                : substr(preg_replace('/[^a-zA-Z0-9_.@-]/', '', $username) ?? '', 0, 60),
            'user_id' => $userId > 0 ? $userId : 0,
        ];
        $events = $audit['recent_events'];
        $events[] = $entry;
        $audit['recent_events'] = array_slice($events, -20);

        if (function_exists('update_option')) {
            update_option(self::AUDIT_OPTION, $audit, false);
        }
        if (function_exists('do_action')) {
            do_action(self::BYPASS_DETECTED_ACTION, $entry);
        }
    }

    /**
     * @return array{detected_requests:int, blocked_requests:int, last_detected_at:?string, last_event:?string, recent_events:list<array<string,mixed>>}
     */
    private function readAudit(): array
    {
        $raw = function_exists('get_option') ? get_option(self::AUDIT_OPTION, []) : [];
        $raw = is_array($raw) ? $raw : [];

        return [
            'detected_requests' => max(0, (int) ($raw['detected_requests'] ?? 0)),
            'blocked_requests' => max(0, (int) ($raw['blocked_requests'] ?? 0)),
            'last_detected_at' => isset($raw['last_detected_at']) && is_string($raw['last_detected_at']) ? $raw['last_detected_at'] : null,
            'last_event' => isset($raw['last_event']) && is_string($raw['last_event']) ? $raw['last_event'] : null,
            'recent_events' => array_values(array_filter((array) ($raw['recent_events'] ?? []), 'is_array')),
        ];
    }

    /**
     * Read-model exposé dans la santé du module User.
     *
     * @return array{status:string, channel:string, detection_hooks:list<string>, blocking:bool, detected_requests:int, blocked_requests:int, last_detected_at:?string, last_event:?string}
     */
    public function readModel(): array
    {
        $audit = $this->readAudit();

        return [
            'status' => self::STATUS_CLOSED,
            'channel' => self::CHANNEL_DISABLED,
            'detection_hooks' => ['login_init', 'authenticate', 'wp_login'],
            'blocking' => true,
            'detected_requests' => $audit['detected_requests'],
            'blocked_requests' => $audit['blocked_requests'],
            'last_detected_at' => $audit['last_detected_at'],
            'last_event' => $audit['last_event'],
        ];
    }
}
