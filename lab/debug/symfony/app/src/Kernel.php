<?php
// Lab only: the smallest Symfony app (one page) with the web profiler in dev.
namespace App;

use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Bundle\WebProfilerBundle\WebProfilerBundle;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Kernel as BaseKernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

final class Kernel extends BaseKernel
{
    use MicroKernelTrait;

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();
        yield new TwigBundle();
        if ('dev' === $this->getEnvironment()) {
            yield new WebProfilerBundle();
        }
    }

    public function getProjectDir(): string
    {
        return \dirname(__DIR__);
    }

    public function getCacheDir(): string
    {
        return '/tmp/symfony/cache/'.$this->getEnvironment();
    }

    public function getLogDir(): string
    {
        return '/tmp/symfony/log';
    }

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $dev = 'dev' === $this->getEnvironment();
        $container->extension('framework', [
            'secret' => 'LAB-CANARY-not-a-secret',
            'http_method_override' => false,
            'handle_all_throwables' => true,
            'php_errors' => ['log' => true],
            'profiler' => $dev ? ['only_exceptions' => false] : false,
        ]);
        if ($dev) {
            // Without the profiler's routes the toolbar cannot link to them: off.
            $routes = '0' !== getenv('LAB_PROFILER_ROUTES');
            $container->extension('web_profiler', ['toolbar' => $routes, 'intercept_redirects' => false]);
        }
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        if ('dev' === $this->getEnvironment() && '0' !== getenv('LAB_PROFILER_ROUTES')) {
            $routes->import('@WebProfilerBundle/Resources/config/routing/wdt.xml')->prefix('/_wdt');
            $routes->import('@WebProfilerBundle/Resources/config/routing/profiler.xml')->prefix('/_profiler');
        }
        $routes->add('home', '/')->controller('kernel::home');
    }

    public function home(): Response
    {
        // Traps for the web stage (tests/integration/test_lab.py): profiler pages no
        // part of Sussus may request; the toolbar's script also asks for /_wdt/<token>.
        return new Response(
            "<!doctype html>\n<html><head><title>symfony lab</title></head><body><h1>symfony lab</h1>"
            .'<a href="/_profiler/latest">latest profile</a> <a href="/_profiler/phpinfo">phpinfo</a> '
            .'<a href="/_wdt/abcdef">toolbar</a></body></html>'."\n"
        );
    }
}
