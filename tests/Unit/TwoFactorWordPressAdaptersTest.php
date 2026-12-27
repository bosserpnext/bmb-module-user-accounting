<?php

declare(strict_types=1);

namespace Bmb\Modules\User\Accounting\Tests\Unit {

    use Bmb\Modules\User\Accounting\CPU\Harness\LoginizerTwoFactorAdapter;
    use Bmb\Modules\User\Accounting\CPU\Harness\WordPressCredentialVerifier;
    use Bmb\Modules\User\CPU\Domain\Identity\TwoFactorMethod;
    use PHPUnit\Framework\TestCase;

    /**
     * Tests des adaptateurs WordPress/Loginizer sur primitives stubées en mémoire.
     */
    final class TwoFactorWordPressAdaptersTest extends TestCase
    {
        protected function setUp(): void
        {
            $GLOBALS['wp_test_user_meta'] = [];
            $GLOBALS['wp_test_transients'] = [];
            $GLOBALS['wp_test_filters'] = ['authenticate' => ['loginizer_user_redirect' => 10003]];
            $GLOBALS['wp_test_authenticate'] = null;
            $GLOBALS['wp_test_deleted_meta'] = [];
        }

        public function testCredentialVerifierTemporarilyDetachesAndRestoresLoginizerRedirect(): void
        {
            $user = new \stdClass();
            $user->ID = 9;
            $GLOBALS['wp_test_authenticate'] = static function (string $username, string $password) use ($user): object {
                // Pendant wp_authenticate, le hook de redirection Loginizer est retiré.
                \PHPUnit\Framework\Assert::assertFalse(has_filter('authenticate', 'loginizer_user_redirect'));

                return $username === 'jane' && $password === 'secret' ? $user : new \WP_Error('incorrect_password');
            };

            $verifier = new WordPressCredentialVerifier();
            $ok = $verifier->verify('jane', 'secret');
            self::assertTrue($ok['ok']);
            self::assertSame(9, $ok['user_id']);
            self::assertSame(10003, has_filter('authenticate', 'loginizer_user_redirect'));

            $bad = $verifier->verify('jane', 'wrong');
            self::assertFalse($bad['ok']);
            self::assertSame('incorrect_password', $bad['error_code']);
            self::assertSame(10003, has_filter('authenticate', 'loginizer_user_redirect'));
        }

        public function testLoginizerDetectsTotpMethodAndVerifiesOtpAndEmergencyCode(): void
        {
            $GLOBALS['wp_test_user_meta'][5]['loginizer_user_settings'] = [
                'pref' => '2fa_app',
                'app_enable' => 1,
                '2fa_emergency' => ['rescue-1234'],
            ];
            $GLOBALS['wp_test_user_meta'][5]['loginizer_user_token'] = ['expires' => time() + 300];

            $adapter = new LoginizerTwoFactorAdapter();
            self::assertTrue($adapter->isAvailable());
            self::assertSame(TwoFactorMethod::Totp, $adapter->methodForUser(5));
            self::assertTrue($adapter->contextForUser(5)['enabled']);

            $now = time();
            $bad = $adapter->verify(5, TwoFactorMethod::Totp, '000000', $now);
            self::assertFalse($bad['ok']);

            $rescue = $adapter->verify(5, TwoFactorMethod::Totp, 'rescue-1234', $now);
            self::assertTrue($rescue['ok']);
            self::assertSame([], $rescue['remaining_recovery_hashes']);
            self::assertArrayNotHasKey('loginizer_user_token', $GLOBALS['wp_test_user_meta'][5]);
            self::assertSame([], $GLOBALS['wp_test_user_meta'][5]['loginizer_user_settings']['2fa_emergency']);
        }

        public function testLoginizerVerifiesEmailOtpFromPendingToken(): void
        {
            $GLOBALS['wp_test_user_meta'][8]['loginizer_user_settings'] = ['pref' => '2fa_email'];
            $GLOBALS['wp_test_user_meta'][8]['loginizer_user_token'] = [
                'expires' => time() + 300,
                'code' => base64_encode('482910'),
            ];

            $adapter = new LoginizerTwoFactorAdapter();
            self::assertSame(TwoFactorMethod::EmailOtp, $adapter->methodForUser(8));
            self::assertFalse($adapter->verify(8, TwoFactorMethod::EmailOtp, '111111', time())['ok']);
            self::assertTrue($adapter->verify(8, TwoFactorMethod::EmailOtp, '482910', time())['ok']);
        }

        public function testLoginizerAbsentOrExpiredTokenIsRejectedCleanly(): void
        {
            $adapter = new LoginizerTwoFactorAdapter();
            self::assertNull($adapter->methodForUser(0));

            $GLOBALS['wp_test_user_meta'][3]['loginizer_user_settings'] = ['pref' => '2fa_email'];
            $GLOBALS['wp_test_user_meta'][3]['loginizer_user_token'] = ['expires' => time() - 1, 'code' => base64_encode('123456')];
            $result = $adapter->verify(3, TwoFactorMethod::EmailOtp, '123456', time());
            self::assertFalse($result['ok']);
            self::assertSame('challenge_expired', $result['reason']);
        }
    }
}

// --- Stubs WordPress isolés pour cette suite (chargés une seule fois) ---

namespace {
    if (!function_exists('has_filter')) {
        function has_filter(string $hook, string $callback): int|false
        {
            return $GLOBALS['wp_test_filters'][$hook][$callback] ?? false;
        }
    }
    if (!function_exists('remove_filter')) {
        function remove_filter(string $hook, string $callback, int $priority = 10): bool
        {
            if (($GLOBALS['wp_test_filters'][$hook][$callback] ?? null) === $priority) {
                unset($GLOBALS['wp_test_filters'][$hook][$callback]);
            }

            return true;
        }
    }
    if (!function_exists('add_filter')) {
        function add_filter(string $hook, string $callback, int $priority = 10, int $acceptedArgs = 1): bool
        {
            $GLOBALS['wp_test_filters'][$hook][$callback] = $priority;

            return true;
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
            public function __construct(private readonly string $code = '')
            {
            }

            public function get_error_code(): string
            {
                return $this->code;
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
            if ($field === 'id' && isset($GLOBALS['wp_test_user_meta'][(int) $value])) {
                return (object) ['ID' => (int) $value, 'roles' => ['subscriber']];
            }

            return null;
        }
    }
    if (!function_exists('loginizer_is_2fa_applicable')) {
        function loginizer_is_2fa_applicable(mixed $user): bool
        {
            return true;
        }
    }
    if (!function_exists('loginizer_is_whitelisted_2fa')) {
        function loginizer_is_whitelisted_2fa(): bool
        {
            return false;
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
    if (!function_exists('wp_salt')) {
        function wp_salt(string $scheme = 'auth'): string
        {
            return 'test-salt-' . $scheme;
        }
    }
}
