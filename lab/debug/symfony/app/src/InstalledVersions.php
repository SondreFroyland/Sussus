<?php
namespace Composer;

// Lab shim. Symfony asks Composer 2's InstalledVersions whether optional
// packages are installed (ContainerBuilder::willBeAvailable). Ubuntu's packages
// come without Composer: "not installed by Composer" makes Symfony fall back to
// class_exists, which the packages' autoloaders answer.
final class InstalledVersions
{
    public static function isInstalled(string $packageName, bool $includeDevRequirements = true): bool
    {
        return false;
    }
}
