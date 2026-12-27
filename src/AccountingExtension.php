<?php

declare(strict_types=1);

namespace Bmb\Modules\User\Accounting;

use Bmb\Modules\User\RegistryModule;
use Bmb\Modules\User\Accounting\CPU\Harness\LoginizerSecurityStateAdapter;
use Bmb\Modules\User\Accounting\CPU\Harness\LoginizerTwoFactorAdapter;
use Bmb\Modules\User\Accounting\CPU\Harness\WordPressCredentialVerifier;

/**
 * Point de raccordement explicite de l'extension enfant `user-accounting`
 * au module parent (identifiant historique gelé (M1)), appelé par le
 * composition root du Host.
 */
final class AccountingExtension
{
    public static function bind(RegistryModule $module): void
    {
        $securityState = new LoginizerSecurityStateAdapter();
        $module->bindAdmissionSecurity(
            new LoginizerTwoFactorAdapter($securityState),
            new WordPressCredentialVerifier($securityState),
            $securityState,
        );
    }
}
