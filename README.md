# Extension enfant `bmbframework/user-accounting`

Extension de `bmbframework/module-user` (identifiant historique gelé (M1) du parent) portant les bindings
spécifiques à **Loginizer / Loginizer Pro** et la fermeture du corridor
WordPress natif (`wp-login.php`).

## Frontières

- Le parent `module-user` reste autonome : il ne connaît ni Loginizer ni cette
  extension. Il expose uniquement les ports génériques
  `CredentialVerifierPort`, `TwoFactorVerifierPort`, `LoginProtectionPort` et
  `MailerPort`.
- L'extension dépend du parent (`enfant → parent`), jamais l'inverse. Aucune
  dépendance Composer circulaire.
- Aucun chargement implicite par présence de dossier : le composition root du
  Host (Legacy `ModuleRuntimeComposition::composeUser()`) appelle
  `AccountingExtension::bind($module)` lorsque le package Composer
  `bmbframework/user-accounting` est installé (dépôt `path`, `symlink: false`).
- Aucune option Loginizer Pro n'est modifiée en base et aucun écran wp-admin
  n'est réécrit : seuls les formulaires BOSS (modale TELET, `/account/login/`,
  `/app/`) consomment l'état en temps réel.
- Le corridor natif WordPress (`closed` / `native_forms_disabled`) est fermé :
  les formulaires natifs redirigent vers `/account/login/`, `/account/register/`,
  `/account/forgot/` et `/account/reset/`, et tout POST direct `log`/`pwd` sur
  `wp-login.php` est détecté, comptabilisé (`blocked_requests`) et refusé en 403
  sans traiter les identifiants ni journaliser de mot de passe. Les flux BOSS
  marqués `beginMediated()` ainsi que l'Auto Login Softaculous (cookie direct
  côté serveur) restent préservés.

## Périmètre `user-mailing` (futur)

L'absorption maîtrisée de GoSMTP Pro et la messagerie des business owners
relèveront d'une extension sœur `user/extensions/user-mailing/`. Le candidat
WordPress + BMB embarque déjà PHPMailer (`wp-includes/PHPMailer/`) : le port
générique minimal `Bmb\Modules\User\CPU\Identity\MailerPort` est prêt côté
parent, et `wp_mail()` reste la primitive de transport sans Symfony Mailer.

## Qualification locale

Depuis le répertoire du package :

```bash
composer test
composer analyse
```
