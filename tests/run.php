<?php

declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Middleware;
use GuzzleHttp\Psr7\Response;
use Supabase\Auth\AuthClient;
use Supabase\Auth\AuthException;

$history = [];
$handler = HandlerStack::create(new MockHandler([
    new Response(200, [], '{"access_token":"access-123","refresh_token":"refresh-456"}'),
    new Response(200, [], '{"id":"user-123"}'),
    new Response(401, [], '{"message":"Invalid token"}'),
    new Response(302, ['Location' => 'https://provider.example/oauth']),
    new Response(200, [], '{"id":"challenge-123"}'),
    new Response(200, [], '{"access_token":"aal2-token"}'),
    new Response(204),
    new Response(200, ['Content-Type' => 'application/xml'], '<metadata/>'),
    new Response(200, [], '{"ok":true}'),
]));
$handler->push(Middleware::history($history));
$http = new Client(['base_uri' => 'https://project.supabase.co/auth/v1/', 'handler' => $handler]);
$auth = new AuthClient('https://project.supabase.co', 'anon-key', $http);

$session = $auth->signInWithPassword(['email' => 'user@example.com', 'password' => 'secret']);
assert($session['access_token'] === 'access-123');
assert($auth->getAccessToken() === 'access-123');
assert($history[0]['request']->getUri()->getPath() === '/auth/v1/token');
assert($history[0]['request']->getUri()->getQuery() === 'grant_type=password');
assert($history[0]['request']->getHeaderLine('apikey') === 'anon-key');
assert($history[0]['request']->getHeaderLine('Authorization') === 'Bearer anon-key');
assert(json_decode((string) $history[0]['request']->getBody(), true)['password'] === 'secret');

$user = $auth->getUser();
assert($user['id'] === 'user-123');
assert($history[1]['request']->getHeaderLine('Authorization') === 'Bearer access-123');

try {
    $auth->getUser();
    assert(false, 'Expected an AuthException for an unsuccessful response.');
} catch (AuthException $exception) {
    assert($exception->statusCode === 401);
    assert($exception->getMessage() === 'Invalid token');
    assert($exception->responseBody === ['message' => 'Invalid token']);
}

$url = $auth->linkIdentity('github', accessToken: 'link-token');
assert($url === 'https://provider.example/oauth');
assert($history[3]['request']->getHeaderLine('Authorization') === 'Bearer link-token');
assert($history[3]['options']['allow_redirects'] === false);

$auth->mfaChallengeAndVerify(
    'factor-123',
    ['code' => '123456', 'captcha_token' => 'captcha-123'],
);
assert(json_decode((string) $history[4]['request']->getBody(), true) === [
    'captcha_token' => 'captcha-123',
]);
assert(json_decode((string) $history[5]['request']->getBody(), true) === [
    'challenge_id' => 'challenge-123',
    'code' => '123456',
]);
assert($auth->getAccessToken() === 'aal2-token');

$auth->signOut();
assert($auth->getAccessToken() === null);

try {
    $auth->request('GET', 'https://attacker.example/collect');
    assert(false, 'Expected absolute Auth endpoints to be rejected.');
} catch (InvalidArgumentException) {
}

$oauthUrl = $auth->signInWithOAuth('github', ['redirect_to' => 'https://app.example/callback']);
assert($oauthUrl === 'https://project.supabase.co/auth/v1/authorize?provider=github&redirect_to=https%3A%2F%2Fapp.example%2Fcallback');

$metadata = $auth->request('GET', 'saml/metadata');
assert($metadata === '<metadata/>');
$auth->request('POST', 'saml/acs', formParams: ['SAMLResponse' => 'encoded-response']);
assert($history[8]['request']->getHeaderLine('Content-Type') === 'application/x-www-form-urlencoded');
assert((string) $history[8]['request']->getBody() === 'SAMLResponse=encoded-response');

$auth->clearSession();
assert($auth->getAccessToken() === null);

echo "AuthClient smoke tests passed.\n";
