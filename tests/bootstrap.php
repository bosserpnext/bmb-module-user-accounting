<?php

declare(strict_types=1);

// Autoloader du parent (bmbframework/module-user + contrats + PHPUnit) :
// l'extension est qualifiée contre les contrats publics du checkout parent.
$parentAutoload = dirname(__DIR__, 3) . '/vendor/autoload.php';
if (!is_file($parentAutoload)) {
    fwrite(STDERR, "Autoloader du module parent introuvable : lancez composer install dans modules/web/php/user.\n");
    exit(1);
}
require $parentAutoload;
require_once dirname(__DIR__, 3) . '/tests/bootstrap.php';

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
