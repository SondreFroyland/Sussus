<?php
// Lab only (lab/compose.d/debug.yml). Symfony from Ubuntu's packages (no Composer): each package ships an
// autoload.php that loads its dependencies' autoloaders.
// Every request, for the lab test (PHP's built-in server does not log requests
// that go through a router script): client "method target protocol" 0.
file_put_contents('/tmp/access.log', sprintf(
    "%s \"%s %s %s\" 0\n",
    $_SERVER['REMOTE_ADDR'],
    $_SERVER['REQUEST_METHOD'],
    $_SERVER['REQUEST_URI'],
    $_SERVER['SERVER_PROTOCOL']
), FILE_APPEND | LOCK_EX);

// Static files (health.txt) straight from the built-in server: no kernel, no profile.
if (is_file(__DIR__.parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH))) {
    return false;
}

require '/usr/share/php/Symfony/Bundle/FrameworkBundle/autoload.php';
require '/usr/share/php/Symfony/Bundle/TwigBundle/autoload.php';
require '/usr/share/php/Symfony/Bundle/WebProfilerBundle/autoload.php';
require __DIR__.'/../src/InstalledVersions.php';
require __DIR__.'/../src/Kernel.php';

use Symfony\Component\HttpFoundation\Request;

$env = 'dev' === getenv('LAB_ENV') ? 'dev' : 'prod';
$kernel = new App\Kernel($env, 'dev' === $env);
$request = Request::createFromGlobals();
$response = $kernel->handle($request);
$response->send();
$kernel->terminate($request, $response);
