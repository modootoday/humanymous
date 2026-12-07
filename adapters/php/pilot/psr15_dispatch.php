<?php

declare(strict_types=1);

/**
 * Clean-room PSR-7 / PSR-15 dispatcher invoking `HumanymousMiddleware`.
 * Reads one JSON request envelope on STDIN and writes one JSON response on STDOUT.
 */

require_once '/opt/php-pilot/vendor/autoload.php';

use Humanymous\Adapter\Php\HumanymousMiddleware;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

$raw = stream_get_contents(STDIN);
if ($raw === false || $raw === '') {
    fwrite(STDERR, "missing request envelope on stdin\n");
    exit(1);
}

$input = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
$pilotBinary = (string) ($input['pilotBinary'] ?? '');
$configPath = (string) ($input['configPath'] ?? '');
$method = (string) ($input['method'] ?? 'POST');
$target = (string) ($input['target'] ?? '/api');
$headers = is_array($input['headers'] ?? null) ? $input['headers'] : [];
$bodyBytes = base64_decode((string) ($input['bodyBase64'] ?? ''), true);
if ($bodyBytes === false) {
    fwrite(STDERR, "invalid bodyBase64\n");
    exit(1);
}
$effectFile = (string) ($input['effectFile'] ?? '');

$psr17 = new Psr17Factory();
$request = new ServerRequest($method, $target, $headers, $psr17->createStream($bodyBytes));
$request = $request->withRequestTarget($target);

$handler = new class ($psr17, $effectFile) implements RequestHandlerInterface {
    public function __construct(
        private readonly Psr17Factory $factory,
        private readonly string $effectFile,
    ) {
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $body = (string) $request->getBody();
        if ($this->effectFile !== '') {
            $record = json_encode([
                'bodyLength' => strlen($body),
                'bodySha256' => hash('sha256', $body),
                'headers' => $request->getHeaders(),
            ], JSON_THROW_ON_ERROR);
            file_put_contents($this->effectFile, $record . "\n", FILE_APPEND | LOCK_EX);
        }

        $response = $this->factory
            ->createResponse(201)
            ->withHeader('Content-Type', 'application/octet-stream')
            ->withBody($this->factory->createStream($body));
        if ($request->hasHeader('X-App-Custom')) {
            $response = $response->withHeader('X-App-Custom', $request->getHeaderLine('X-App-Custom'));
        }
        return $response;
    }
};

$middleware = new HumanymousMiddleware($pilotBinary, $configPath, $psr17, $psr17, 1024);
$response = $middleware->process($request, $handler);

$outHeaders = [];
foreach ($response->getHeaders() as $name => $values) {
    $outHeaders[strtolower((string) $name)] = $values;
}

echo json_encode([
    'status' => $response->getStatusCode(),
    'headers' => $outHeaders,
    'bodyBase64' => base64_encode((string) $response->getBody()),
], JSON_THROW_ON_ERROR) . "\n";
