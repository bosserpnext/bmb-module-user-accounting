<?php

declare(strict_types=1);

namespace Bmb\Modules\User\Accounting\Tests\Unit {

    use Bmb\Modules\User\Accounting\AccountingExtension;
    use Bmb\Modules\User\Accounting\CPU\Harness\LoginizerSecurityStateAdapter;
    use Bmb\Modules\User\Accounting\CPU\Harness\LoginizerTwoFactorAdapter;
    use Bmb\Modules\User\Accounting\Integration\WordPress\NativeLoginCorridorMonitor;
    use Bmb\Modules\User\Accounting\CPU\Harness\WordPressCredentialVerifier;
    use Bmb\Modules\User\CPU\Domain\Identity\TwoFactorMethod;
    use Bmb\Modules\User\RegistryModule;
    use PHPUnit\Framework\TestCase;

    /**
     * Qualification des bindings Loginizer Pro (verrouillage, IP, erreurs) et
     * de la fermeture du corridor WordPress natif (`closed`).
     */
    final class LoginizerSecurityAndCorridorTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['wp_test_user_meta'] = [];
            $GLOBALS['wp_test_users'] = [
                5 => ['ID' => 5, 'user_login' => 'jane', 'user_email' => 'jane@example.test', 'roles' => ['administrator']],
                6 => ['ID' => 6, 'user_login' => 'jean', 'user_email' => 'jean@example.test', 'roles' => ['subscriber']],
            ];
            $GLOBALS['wp_test_transients'] = [];
            $GLOBALS['wp_test_options'] = [];
            $GLOBALS['wp_test_actions'] = [];
            $GLOBALS['wp_test_filters'] = ['authenticate' => ['loginizer_user_redirect' => 10003]];
            $GLOBALS['wp_test_authenticate'] = null;
            $GLOBALS['wp_test_deleted_meta'] = [];
            $GLOBALS['wp_test_loginizer_calls'] = [];
            $GLOBALS['wp_test_corridor_hooks'] = [];
            $GLOBALS['wp_test_loginizer_applicable_roles'] = ['administrator', 'subscriber'];
            $GLOBALS['loginizer'] = [
                'disable_brute' => 0,
                'trusted_ips' => 0,
                'msg' => [
                    'ip_blacklisted' => 'Votre adresse IP est bloquée.',
                    'user_blacklisted' => 'Ce compte est temporairement bloqué.',
                    'lockout_err' => 'Trop de tentatives.',
                ],
            ];
            unset($GLOBALS['lz_error']);
            NativeLoginCorridorMonitor::endMediated();
        }

        public function testDependencyStatusReflectsLoadedLoginizerPro(): void
        {
            $adapter = new LoginizerSecurityStateAdapter();
            $status = $adapter->dependencyStatus();
            self::assertTrue($status['present']);
            self::assertTrue($status['pro_present']);
            self::assertSame('2.1.4', $status['version']);
            self::assertSame('2.1.4', $status['pro_version']);
            self::assertTrue($status['brute_force_enabled']);

            $GLOBALS['loginizer']['disable_brute'] = 1;
            self::assertFalse($adapter->dependencyStatus()['brute_force_enabled']);
        }

        public function testCheckLoginAllowedHonoursWhitelistBeforeLockout(): void
        {
            $GLOBALS['wp_test_loginizer_calls']['whitelist'] = true;
            $GLOBALS['wp_test_loginizer_calls']['can_login'] = false;
            $adapter = new LoginizerSecurityStateAdapter();

            $result = $adapter->checkLoginAllowed('jane');
            self::assertTrue($result['allowed']);
            self::assertTrue($result['whitelisted']);
            self::assertSame(1, $GLOBALS['loginizer']['ip_is_whitelisted']);
        }

        public function testCheckLoginAllowedBlocksBlacklistedIpAndUsernameAndLockout(): void
        {
            $adapter = new LoginizerSecurityStateAdapter();

            $GLOBALS['wp_test_loginizer_calls']['blacklist'] = true;
            $blocked = $adapter->checkLoginAllowed('jane');
            self::assertFalse($blocked['allowed']);
            self::assertSame('ip_blacklisted', $blocked['code']);
            self::assertSame('Votre adresse IP est bloquée.', $blocked['message']);

            $GLOBALS['wp_test_loginizer_calls']['blacklist'] = false;
            $GLOBALS['wp_test_loginizer_calls']['user_blacklist'] = 'jane';
            $userBlocked = $adapter->checkLoginAllowed('jane');
            self::assertFalse($userBlocked['allowed']);
            self::assertSame('user_blacklisted', $userBlocked['code']);
            self::assertSame('Ce compte est temporairement bloqué.', $userBlocked['message']);

            $GLOBALS['wp_test_loginizer_calls']['user_blacklist'] = '';
            $GLOBALS['wp_test_loginizer_calls']['can_login'] = false;
            $GLOBALS['lz_error']['ip_blocked'] = '<b>Trop de tentatives.</b> Réessayez dans 15 minutes.';
            $locked = $adapter->checkLoginAllowed('jane');
            self::assertFalse($locked['allowed']);
            self::assertSame('ip_blocked', $locked['code']);
            self::assertSame('Trop de tentatives. Réessayez dans 15 minutes.', $locked['message']);
            self::assertSame('login_rate_limited', $adapter->messageKeyForErrorCode('ip_blocked'));
        }

        public function testCredentialVerifierBlocksBeforeAuthenticateAndMarksCorridorMediated(): void
        {
            $GLOBALS['wp_test_loginizer_calls']['can_login'] = false;
            $GLOBALS['lz_error']['ip_blocked'] = 'Verrouillage actif.';
            $verifier = new WordPressCredentialVerifier();
            $blocked = $verifier->verify('jane', 'secret');
            self::assertFalse($blocked['ok']);
            self::assertSame('ip_blocked', $blocked['error_code']);
            self::assertSame('Verrouillage actif.', $blocked['error_message']);

            $GLOBALS['wp_test_loginizer_calls']['can_login'] = true;
            $GLOBALS['wp_test_authenticate'] = static function (string $username, string $password): object {
                self::assertTrue(NativeLoginCorridorMonitor::isMediated(), 'Le corridor BOSS doit être marqué médiationné.');
                $user = $GLOBALS['wp_test_users'][5];
                if ($username === 'jane' && $password === 'secret') {
                    return (object) $user;
                }

                return new \WP_Error('incorrect_password', 'Mot de passe incorrect.');
            };

            $ok = $verifier->verify('jane', 'secret');
            self::assertTrue($ok['ok']);
            self::assertFalse(NativeLoginCorridorMonitor::isMediated());

            $bad = $verifier->verify('jane', 'mauvais');
            self::assertFalse($bad['ok']);
            self::assertSame('incorrect_password', $bad['error_code']);
            self::assertSame('Mot de passe incorrect.', $bad['error_message']);
        }

        public function testTwoFactorFailureIsCountedByLoginizerAntiBruteForce(): void
        {
            $GLOBALS['wp_test_user_meta'][6]['loginizer_user_settings'] = [
                'pref' => 'question',
                'question' => 'Quelle est votre ville ?',
                'answer' => base64_encode('Douala'),
            ];
            $GLOBALS['wp_test_user_meta'][6]['loginizer_user_token'] = ['expires' => time() + 300];

            $adapter = new LoginizerTwoFactorAdapter();
            self::assertSame(TwoFactorMethod::SecurityQuestion, $adapter->methodForUser(6));
            self::assertFalse($adapter->verify(6, TwoFactorMethod::SecurityQuestion, 'Yaounde', time())['ok']);
            self::assertSame(['jean | 2FA-security_question'], $GLOBALS['wp_test_loginizer_calls']['2fa_failed']);

            $ok = $adapter->verify(6, TwoFactorMethod::SecurityQuestion, 'Douala', time());
            self::assertTrue($ok['ok']);
            self::assertArrayNotHasKey('loginizer_user_token', $GLOBALS['wp_test_user_meta'][6]);
        }

        public function testRoleApplicabilityIsEvaluatedInRealTime(): void
        {
            $GLOBALS['wp_test_user_meta'][6]['loginizer_user_settings'] = ['pref' => '2fa_email'];
            $GLOBALS['wp_test_loginizer_calls']['applicable'] = false;

            $adapter = new LoginizerTwoFactorAdapter();
            self::assertNull($adapter->methodForUser(6));

            $GLOBALS['wp_test_loginizer_calls']['applicable'] = true;
            self::assertSame(TwoFactorMethod::EmailOtp, $adapter->methodForUser(6));
        }

        public function testNativeCorridorBlocksDirectLoginPostOncePerRequestWithoutLoggingPassword(): void
        {
            $monitor = new NativeLoginCorridorMonitor();
            $monitor->boot();

            $captured = [];
            $GLOBALS['wp_test_actions']['bosserpnext/user_native_login_bypass_detected'][] = static function (array $entry) use (&$captured): void {
                $captured[] = $entry;
            };
            self::assertSame(2, $GLOBALS['wp_test_corridor_hooks']['login_init']['NativeLoginCorridorMonitor'] ?? null);
            self::assertSame(9999, $GLOBALS['wp_test_corridor_hooks']['authenticate']['NativeLoginCorridorMonitor'] ?? null);
            self::assertSame(5, $GLOBALS['wp_test_corridor_hooks']['wp_login']['NativeLoginCorridorMonitor'] ?? null);

            $_SERVER['REQUEST_METHOD'] = 'POST';
            $_SERVER['SCRIPT_NAME'] = '/wp-login.php';
            $_SERVER['REQUEST_URI'] = '/wp-login.php';
            $_POST = ['log' => 'bosserpnext', 'pwd' => 'secret-not-logged'];
            $_REQUEST = [];

            self::assertTrue($monitor->isUnmediatedNativeLoginPost());
            self::assertTrue($monitor->interceptUnmediatedLoginPost());
            self::assertTrue($monitor->interceptUnmediatedLoginPost(), 'double interception dédupliquée');
            $monitor->observeLoginInit();
            self::assertCount(1, $captured);
            self::assertSame('native_forms_disabled', $captured[0]['channel']);
            self::assertSame('closed', $captured[0]['status']);
            self::assertTrue($captured[0]['blocked']);

            // `observeAuthenticate` observe sans jamais interrompre un appel
            // `wp_authenticate()` non médiatisé (REST API, Application Passwords).
            $user = $monitor->observeAuthenticate(new \stdClass(), 'bosserpnext', 'secret-not-logged');
            self::assertInstanceOf(\stdClass::class, $user);
            $monitor->observeWpLogin('bosserpnext', (object) ['ID' => 1]);

            $model = $monitor->readModel();
            self::assertSame('closed', $model['status']);
            self::assertSame('native_forms_disabled', $model['channel']);
            self::assertTrue($model['blocking']);
            self::assertSame(1, $model['detected_requests']);
            self::assertSame(1, $model['blocked_requests']);
            self::assertSame('wp_login', $model['last_event']);

            $saved = $GLOBALS['wp_test_options'][NativeLoginCorridorMonitor::AUDIT_OPTION];
            self::assertSame('bosserpnext', $saved['recent_events'][0]['user_login']);
            self::assertStringNotContainsString('secret-not-logged', json_encode($saved));

            // Un appel médiationné BOSS n'est jamais intercepté ni comptabilisé.
            NativeLoginCorridorMonitor::beginMediated();
            self::assertFalse($monitor->isUnmediatedNativeLoginPost());
            self::assertFalse($monitor->interceptUnmediatedLoginPost());
            $monitor->observeAuthenticate(new \stdClass(), 'bosserpnext', 'x');
            $monitor->observeWpLogin('bosserpnext', (object) ['ID' => 1]);
            NativeLoginCorridorMonitor::endMediated();
            self::assertSame(1, $monitor->readModel()['detected_requests']);
            self::assertSame(1, $monitor->readModel()['blocked_requests']);
        }

        public function testNativeCorridorIgnoresPostpassAndOtherActions(): void
        {
            $monitor = new NativeLoginCorridorMonitor();
            $_SERVER['REQUEST_METHOD'] = 'POST';
            $_SERVER['SCRIPT_NAME'] = '/wp-login.php';
            $_SERVER['REQUEST_URI'] = '/wp-login.php?action=postpass';

            $_REQUEST = ['action' => 'postpass'];
            $_POST = ['post_password' => 'article-secret', 'redirect_to' => 'https://example.test/article/'];
            self::assertFalse($monitor->interceptUnmediatedLoginPost());

            $_REQUEST = ['action' => 'lostpassword'];
            $_POST = ['user_login' => 'jane'];
            self::assertFalse($monitor->interceptUnmediatedLoginPost());

            $_SERVER['REQUEST_METHOD'] = 'GET';
            self::assertFalse($monitor->interceptUnmediatedLoginPost());
            self::assertSame(0, $monitor->readModel()['blocked_requests']);
        }

        public function testRegistryHealthDetailsExposeManagedDependencyReadModel(): void
        {
            $module = new RegistryModule(new \wpdb(''));
            $module->register();
            AccountingExtension::bind($module);
            $report = $module->healthCheck();

            // Le wpdb factice n'a pas les tables métier : la santé peut être
            // dégradée, mais le read-model de dépendances reste exposé.
            self::assertContains($report->status->value, ['healthy', 'degraded']);
            self::assertSame('present', $report->details['loginizer_pro']['status']);
            self::assertSame('2.1.4', $report->details['loginizer_pro']['version']);
            self::assertSame('loginizer', $report->details['two_factor']['provider']);
            self::assertSame('closed', $report->details['native_login_corridor']['status']);
            self::assertSame('native_forms_disabled', $report->details['native_login_corridor']['channel']);
            self::assertTrue($report->details['native_login_corridor']['blocking']);
            self::assertArrayHasKey('blocked_requests', $report->details['native_login_corridor']);
            self::assertArrayNotHasKey('detected_requests', $report->details['loginizer_pro']);
        }
    }
}

namespace {
    if (!defined('LOGINIZER_VERSION')) {
        define('LOGINIZER_VERSION', '2.1.4');
    }
    if (!defined('LOGINIZER_PRO_VERSION')) {
        define('LOGINIZER_PRO_VERSION', '2.1.4');
    }
    if (!function_exists('add_action')) {
        /** @param callable|array{0:object,1:string} $callback */
        function add_action(string $hook, callable|array $callback, int $priority = 10, int $acceptedArgs = 1): bool
        {
            $GLOBALS['wp_test_corridor_hooks'][$hook][is_array($callback) ? (new ReflectionClass($callback[0]))->getShortName() : 'closure'] = $priority;
            $name = is_array($callback) && is_string($callback[1]) ? $callback[1] : '';
            if ($hook === 'bosserpnext/user_native_login_bypass_detected' || $name === 'observeWpLogin') {
                $GLOBALS['wp_test_actions'][$hook][] = $callback;
            }

            return true;
        }
    }
    if (!function_exists('do_action')) {
        function do_action(string $hook, mixed ...$args): void
        {
            foreach ($GLOBALS['wp_test_actions'][$hook] ?? [] as $callback) {
                if (is_callable($callback)) {
                    $callback(...$args);
                }
            }
        }
    }
    if (!function_exists('get_option')) {
        function get_option(string $key, mixed $default = false): mixed
        {
            return $GLOBALS['wp_test_options'][$key] ?? $default;
        }
    }
    if (!function_exists('update_option')) {
        function update_option(string $key, mixed $value, mixed $autoload = null): bool
        {
            $GLOBALS['wp_test_options'][$key] = $value;

            return true;
        }
    }
    if (!function_exists('has_filter')) {
        /** @param callable|array{0:object,1:string}|string $callback */
        function has_filter(string $hook, callable|array|string $callback): int|false
        {
            $key = is_string($callback) ? $callback : (is_array($callback) ? (new ReflectionClass($callback[0]))->getShortName() . '::' . $callback[1] : 'closure');

            return $GLOBALS['wp_test_filters'][$hook][$key] ?? false;
        }
    }
    if (!function_exists('remove_filter')) {
        /** @param callable|array{0:object,1:string}|string $callback */
        function remove_filter(string $hook, callable|array|string $callback, int $priority = 10): bool
        {
            $key = is_string($callback) ? $callback : (is_array($callback) ? (new ReflectionClass($callback[0]))->getShortName() . '::' . $callback[1] : 'closure');
            if (($GLOBALS['wp_test_filters'][$hook][$key] ?? null) === $priority) {
                unset($GLOBALS['wp_test_filters'][$hook][$key]);
            }

            return true;
        }
    }
    if (!function_exists('add_filter')) {
        /** @param callable|array{0:object,1:string}|string $callback */
        function add_filter(string $hook, callable|array|string $callback, int $priority = 10, int $acceptedArgs = 1): bool
        {
            $key = is_string($callback) ? $callback : (is_array($callback) ? (new ReflectionClass($callback[0]))->getShortName() . '::' . $callback[1] : 'closure');
            $GLOBALS['wp_test_filters'][$hook][$key] = $priority;
            if (is_array($callback)) {
                $short = (new ReflectionClass($callback[0]))->getShortName();
                $GLOBALS['wp_test_corridor_hooks'][$hook][$short] = $priority;
            }

            return true;
        }
    }
    if (!function_exists('apply_filters')) {
        function apply_filters(string $hook, mixed $value, mixed ...$args): mixed
        {
            return $value;
        }
    }
    if (!function_exists('wp_authenticate')) {
        function wp_authenticate(string $username, string $password): object
        {
            return ($GLOBALS['wp_test_authenticate'])($username, $password);
        }
    }
    if (!class_exists('WP_Error')) {
        class WP_Error
        {
            public function __construct(private readonly string $code = '', private readonly string $message = '')
            {
            }

            public function get_error_code(): string
            {
                return $this->code;
            }

            public function get_error_message(string $code = ''): string
            {
                return $this->message;
            }
        }
    }
    if (!function_exists('is_wp_error')) {
        function is_wp_error(mixed $thing): bool
        {
            return $thing instanceof WP_Error;
        }
    }
    if (!function_exists('get_user_meta')) {
        function get_user_meta(int $userId, string $key = '', bool $single = false): mixed
        {
            $all = $GLOBALS['wp_test_user_meta'][$userId] ?? [];

            return $single ? ($all[$key] ?? '') : $all;
        }
    }
    if (!function_exists('update_user_meta')) {
        function update_user_meta(int $userId, string $key, mixed $value): bool
        {
            $GLOBALS['wp_test_user_meta'][$userId][$key] = $value;

            return true;
        }
    }
    if (!function_exists('delete_user_meta')) {
        function delete_user_meta(int $userId, string $key): bool
        {
            $GLOBALS['wp_test_deleted_meta'][] = [$userId, $key];
            unset($GLOBALS['wp_test_user_meta'][$userId][$key]);

            return true;
        }
    }
    if (!function_exists('get_user_by')) {
        function get_user_by(string $field, int|string $value): ?object
        {
            foreach ($GLOBALS['wp_test_users'] ?? [] as $id => $row) {
                if (($field === 'id' && (int) $value === (int) $id) || ($field === 'login' && (string) $value === $row['user_login'])) {
                    return (object) $row;
                }
            }

            return null;
        }
    }
    if (!function_exists('loginizer_is_2fa_applicable')) {
        function loginizer_is_2fa_applicable(mixed $user): bool
        {
            return $GLOBALS['wp_test_loginizer_calls']['applicable'] ?? true;
        }
    }
    if (!function_exists('loginizer_is_whitelisted_2fa')) {
        function loginizer_is_whitelisted_2fa(): bool
        {
            return false;
        }
    }
    if (!function_exists('loginizer_is_whitelisted')) {
        function loginizer_is_whitelisted(): bool
        {
            return $GLOBALS['wp_test_loginizer_calls']['whitelist'] ?? false;
        }
    }
    if (!function_exists('loginizer_is_blacklisted')) {
        function loginizer_is_blacklisted(): bool
        {
            return $GLOBALS['wp_test_loginizer_calls']['blacklist'] ?? false;
        }
    }
    if (!function_exists('loginizer_user_blacklisted')) {
        function loginizer_user_blacklisted(string $username): bool
        {
            return ($GLOBALS['wp_test_loginizer_calls']['user_blacklist'] ?? '') === $username;
        }
    }
    if (!function_exists('loginizer_can_login')) {
        function loginizer_can_login(): bool
        {
            return $GLOBALS['wp_test_loginizer_calls']['can_login'] ?? true;
        }
    }
    if (!function_exists('loginizer_login_failed')) {
        function loginizer_login_failed(string $username, string $is2fa = ''): void
        {
            $GLOBALS['wp_test_loginizer_calls']['2fa_failed'][] = $username;
        }
    }
    if (!function_exists('loginizer_user_token')) {
        /** @param array<string, mixed> $r */
        function loginizer_user_token(int $uid, array $r = []): string
        {
            $r['expires'] = time() + 600;
            update_user_meta($uid, 'loginizer_user_token', $r);

            return 'lz-token-' . $uid;
        }
    }
    if (!function_exists('loginizer_2fa_app')) {
        /** @return array<string, mixed> */
        function loginizer_2fa_app(int $uid): array
        {
            return ['2fa_otp' => '654321'];
        }
    }
    if (!function_exists('loginizer_login_success')) {
        function loginizer_login_success(string $login, object $user): void
        {
        }
    }
    if (!function_exists('delete_transient')) {
        function delete_transient(string $key): bool
        {
            unset($GLOBALS['wp_test_transients'][$key]);

            return true;
        }
    }
    if (!function_exists('wp_unslash')) {
        function wp_unslash(mixed $value): mixed
        {
            return $value;
        }
    }
    if (!function_exists('sanitize_key')) {
        function sanitize_key(string $key): string
        {
            return strtolower((string) preg_replace('/[^a-z0-9_\-]/', '', $key));
        }
    }
    if (!function_exists('sanitize_text_field')) {
        function sanitize_text_field(string $text): string
        {
            return trim($text);
        }
    }
    if (!function_exists('sanitize_user')) {
        function sanitize_user(string $username, bool $strict = false): string
        {
            return trim($username);
        }
    }
    if (!function_exists('wp_strip_all_tags')) {
        function wp_strip_all_tags(string $text): string
        {
            return strip_tags($text);
        }
    }
    if (!function_exists('wp_salt')) {
        function wp_salt(string $scheme = 'auth'): string
        {
            return 'test-salt-' . $scheme;
        }
    }
}
