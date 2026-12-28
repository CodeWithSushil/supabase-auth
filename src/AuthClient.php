<?php

declare(strict_types=1);

namespace Supabase\Auth;

use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;

final class AuthClient
{
    private readonly ClientInterface $httpClient;
    private readonly string $baseUri;
    private ?string $accessToken = null;

    public function __construct(
        string $supabaseUrl,
        private readonly string $apiKey,
        ?ClientInterface $httpClient = null,
    ) {
        if (trim($apiKey) === '') {
            throw new \InvalidArgumentException('The Supabase API key cannot be empty.');
        }

        $supabaseUrl = rtrim($supabaseUrl, '/');
        if ($supabaseUrl === '' || filter_var($supabaseUrl, FILTER_VALIDATE_URL) === false) {
            throw new \InvalidArgumentException('A valid Supabase project URL is required.');
        }
        $urlParts = parse_url($supabaseUrl);
        if ($urlParts === false || isset($urlParts['query']) || isset($urlParts['fragment'])) {
            throw new \InvalidArgumentException('The Supabase project URL cannot contain a query or fragment.');
        }

        $this->baseUri = str_ends_with($supabaseUrl, '/auth/v1')
            ? $supabaseUrl . '/'
            : $supabaseUrl . '/auth/v1/';
        $this->httpClient = $httpClient ?? new Client(['base_uri' => $this->baseUri]);
    }

    public function signUp(array $credentials): array
    {
        return $this->request('POST', 'signup', body: $credentials);
    }

    public function signInWithPassword(array $credentials): array
    {
        return $this->request('POST', 'token', ['grant_type' => 'password'], $credentials);
    }

    public function signInAnonymously(array $options = []): array
    {
        return $this->signUp($options);
    }

    public function signInWithOtp(array $credentials): array
    {
        return $this->request('POST', 'otp', body: $credentials);
    }

    public function verifyOtp(array $credentials): array
    {
        return $this->request('POST', 'verify', body: $credentials);
    }

    public function resend(array $options): array
    {
        return $this->request('POST', 'resend', body: $options);
    }

    public function signInWithIdToken(array $credentials): array
    {
        return $this->request('POST', 'token', ['grant_type' => 'id_token'], $credentials);
    }

    public function refreshSession(string $refreshToken): array
    {
        return $this->request(
            'POST',
            'token',
            ['grant_type' => 'refresh_token'],
            ['refresh_token' => $refreshToken],
        );
    }

    public function signInWithOAuth(string $provider, array $options = []): string
    {
        return $this->authorizationUrl('authorize', ['provider' => $provider] + $options);
    }

    public function signInWithSso(array $options): array
    {
        return $this->request('GET', 'sso', $options);
    }

    public function signOut(string $scope = 'global', ?string $accessToken = null): array
    {
        $response = $this->request('POST', 'logout', ['scope' => $scope], accessToken: $accessToken);
        if ($accessToken === null || $accessToken === $this->accessToken) {
            $this->clearSession();
        }

        return $response;
    }

    public function getUser(?string $accessToken = null): array
    {
        return $this->request('GET', 'user', accessToken: $accessToken);
    }

    public function updateUser(array $attributes, ?string $accessToken = null): array
    {
        return $this->request('PUT', 'user', body: $attributes, accessToken: $accessToken);
    }

    public function resetPasswordForEmail(string $email, array $options = []): array
    {
        return $this->request('POST', 'recover', body: ['email' => $email] + $options);
    }

    public function reauthenticate(?string $accessToken = null): array
    {
        return $this->request('POST', 'reauthenticate', accessToken: $accessToken);
    }

    public function inviteUserByEmail(string $email, array $options = []): array
    {
        return $this->request('POST', 'invite', body: ['email' => $email] + $options);
    }

    public function listIdentities(?string $accessToken = null): array
    {
        return $this->request('GET', 'user/identities', accessToken: $accessToken);
    }

    public function linkIdentity(
        string $provider,
        array $options = [],
        ?string $accessToken = null,
    ): string {
        $token = $accessToken ?? $this->accessToken ?? $this->apiKey;

        try {
            $response = $this->httpClient->request(
                'GET',
                $this->baseUri . 'user/identities/authorize',
                [
                    'headers' => [
                        'apikey' => $this->apiKey,
                        'Authorization' => 'Bearer ' . $token,
                        'Accept' => 'application/json',
                    ],
                    'query' => ['provider' => $provider] + $options,
                    'allow_redirects' => false,
                    'http_errors' => false,
                ],
            );
        } catch (GuzzleException $exception) {
            throw new AuthException($exception->getMessage(), 0, null, $exception);
        }

        $status = $response->getStatusCode();
        $location = $response->getHeaderLine('Location');
        if ($status >= 300 && $status < 400 && $location !== '') {
            return $location;
        }

        $data = $this->decodeResponse($response);
        if ($status < 200 || $status >= 300) {
            throw $this->createApiException($response, $data);
        }
        if (is_array($data) && isset($data['url']) && is_string($data['url'])) {
            return $data['url'];
        }

        throw new AuthException(
            'The identity link response did not contain an authorization URL.',
            $status,
            $data,
        );
    }

    public function authorizationUrl(
        string $endpoint,
        array $query = [],
    ): string {
        $queryString = http_build_query($query, '', '&', PHP_QUERY_RFC3986);
        $url = $this->baseUri . $this->normalizeEndpoint($endpoint);
        if ($queryString !== '') {
            $url .= '?' . $queryString;
        }

        return $url;
    }

    public function unlinkIdentity(string $identityId, ?string $accessToken = null): array
    {
        return $this->request(
            'DELETE',
            'user/identities/' . rawurlencode($identityId),
            accessToken: $accessToken,
        );
    }

    public function adminCreateUser(array $attributes): array
    {
        return $this->request('POST', 'admin/users', body: $attributes);
    }

    public function adminListUsers(array $query = []): array
    {
        return $this->request('GET', 'admin/users', $query);
    }

    public function adminGetUserById(string $userId): array
    {
        return $this->request('GET', 'admin/users/' . rawurlencode($userId));
    }

    public function adminUpdateUserById(string $userId, array $attributes): array
    {
        return $this->request('PUT', 'admin/users/' . rawurlencode($userId), body: $attributes);
    }

    public function adminDeleteUser(string $userId): array
    {
        return $this->request('DELETE', 'admin/users/' . rawurlencode($userId));
    }

    public function adminGenerateLink(array $options): array
    {
        return $this->request('POST', 'admin/generate_link', body: $options);
    }

    public function mfaListFactors(?string $accessToken = null): array
    {
        return $this->request('GET', 'factors', accessToken: $accessToken);
    }

    public function mfaEnroll(array $options, ?string $accessToken = null): array
    {
        return $this->request('POST', 'factors', body: $options, accessToken: $accessToken);
    }

    public function mfaUnenroll(string $factorId, ?string $accessToken = null): array
    {
        return $this->request(
            'DELETE',
            'factors/' . rawurlencode($factorId),
            accessToken: $accessToken,
        );
    }

    public function mfaChallenge(string $factorId, array $options = [], ?string $accessToken = null): array
    {
        return $this->request(
            'POST',
            'factors/' . rawurlencode($factorId) . '/challenge',
            body: $options,
            accessToken: $accessToken,
        );
    }

    public function mfaVerify(
        string $factorId,
        array $credentials,
        ?string $accessToken = null,
    ): array {
        return $this->request(
            'POST',
            'factors/' . rawurlencode($factorId) . '/verify',
            body: $credentials,
            accessToken: $accessToken,
        );
    }

    public function mfaChallengeAndVerify(
        string $factorId,
        array $credentials,
        ?string $accessToken = null,
    ): array {
        $challengeOptions = array_intersect_key(
            $credentials,
            array_flip(['captcha_token', 'channel']),
        );
        $challenge = $this->mfaChallenge($factorId, $challengeOptions, $accessToken);
        $challengeId = $challenge['id'] ?? null;
        if (!is_string($challengeId) || $challengeId === '') {
            throw new RuntimeException('The MFA challenge response did not contain an id.');
        }

        $verification = array_diff_key($credentials, array_flip(['captcha_token', 'channel']));

        return $this->mfaVerify(
            $factorId,
            ['challenge_id' => $challengeId] + $verification,
            $accessToken,
        );
    }

    public function mfaGetAuthenticatorAssuranceLevel(?string $accessToken = null): array
    {
        return $this->request('GET', 'factors/aal', accessToken: $accessToken);
    }

    public function setSession(string $accessToken): void
    {
        if ($accessToken === '') {
            throw new \InvalidArgumentException('The access token cannot be empty.');
        }

        $this->accessToken = $accessToken;
    }

    public function clearSession(): void
    {
        $this->accessToken = null;
    }

    public function getAccessToken(): ?string
    {
        return $this->accessToken;
    }

    /**
     * Send a request to any endpoint under /auth/v1.
     *
     * @throws AuthException when the Auth API returns a non-success response.
     */
    public function request(
        string $method,
        string $endpoint,
        array $query = [],
        ?array $body = null,
        ?string $accessToken = null,
        ?array $formParams = null,
    ): array|string {
        if ($body !== null && $formParams !== null) {
            throw new \InvalidArgumentException('Use either a JSON body or form parameters, not both.');
        }

        $token = $accessToken ?? $this->accessToken ?? $this->apiKey;
        $options = [
            'headers' => [
                'apikey' => $this->apiKey,
                'Authorization' => 'Bearer ' . $token,
                'Accept' => 'application/json',
            ],
            'http_errors' => false,
        ];
        if ($body !== null) {
            $options['json'] = $body;
        }
        if ($formParams !== null) {
            $options['form_params'] = $formParams;
        }
        if ($query !== []) {
            $options['query'] = $query;
        }

        try {
            $response = $this->httpClient->request(
                strtoupper($method),
                $this->baseUri . $this->normalizeEndpoint($endpoint),
                $options,
            );
        } catch (GuzzleException $exception) {
            throw new AuthException($exception->getMessage(), 0, null, $exception);
        }

        $data = $this->decodeResponse($response);
        if ($response->getStatusCode() < 200 || $response->getStatusCode() >= 300) {
            throw $this->createApiException($response, $data);
        }

        if (is_array($data) && isset($data['access_token']) && is_string($data['access_token'])) {
            $this->accessToken = $data['access_token'];
        }

        return is_array($data) || is_string($data) ? $data : [];
    }

    private function decodeResponse(ResponseInterface $response): array|string|null
    {
        $content = (string) $response->getBody();
        if ($content === '') {
            return null;
        }

        try {
            $decoded = json_decode($content, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return $content;
        }

        return is_array($decoded) || is_string($decoded) ? $decoded : $content;
    }

    private function normalizeEndpoint(string $endpoint): string
    {
        $endpoint = ltrim($endpoint, '/');
        $parts = parse_url($endpoint);
        $path = $parts['path'] ?? '';
        $decodedPath = rawurldecode($path);
        $hasTraversal = in_array('..', explode('/', $decodedPath), true);

        if (
            $endpoint === ''
            || $parts === false
            || isset($parts['scheme'])
            || isset($parts['host'])
            || isset($parts['query'])
            || isset($parts['fragment'])
            || str_contains($endpoint, '\\')
            || $hasTraversal
        ) {
            throw new \InvalidArgumentException('Auth endpoints must be relative paths under /auth/v1.');
        }

        return $endpoint;
    }

    private function createApiException(
        ResponseInterface $response,
        array|string|null $data,
    ): AuthException {
        $message = 'Supabase Auth request failed with status ' . $response->getStatusCode() . '.';
        if (is_array($data)) {
            foreach (['msg', 'message', 'error_description', 'error'] as $field) {
                if (isset($data[$field]) && is_string($data[$field])) {
                    $message = $data[$field];
                    break;
                }
            }
        } elseif (is_string($data) && $data !== '') {
            $message = $data;
        }

        return new AuthException($message, $response->getStatusCode(), $data);
    }
}
