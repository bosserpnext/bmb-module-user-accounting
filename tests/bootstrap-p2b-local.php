<?php

declare(strict_types=1);

// Bootstrap local P2b (non tracké) : l'extension est qualifiée contre le
// parent RANGÉ du worktree pb/p2-user — même protocole que tests/bootstrap.php.
$parentRoot = 'H:/Documents/Uncompressed/byContext/ResearchCenter/FetichesDesSciences/pratique/in-infrastructure-management/contexts/boss/technologies/bmb/modules/web/php/user-p2b-wt';
require $parentRoot . '/vendor/autoload.php';
require_once $parentRoot . '/tests/bootstrap.php';

$extensionRoot = dirname(__DIR__);
spl_autoload_register(static function (string $class) use ($extensionRoot): void {
    $prefixes = [
        'Bmb\\Modules\\User\\Accounting\\Tests\\' => $extensionRoot . '/tests/',
        'Bmb\\Modules\\User\\Accounting\\' => $extensionRoot . '/src/',
    ];
    foreach ($prefixes as $prefix => $baseDir) {
        if (str_starts_with($class, $prefix)) {
            $file = $baseDir . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
            if (is_file($file)) {
                require $file;
            }
            return;
        }
    }
});
