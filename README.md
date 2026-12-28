# Supabase Auth for PHP

A Guzzle-powered client for the Supabase Auth REST API.

## Requirements

- PHP 8.1+
- Composer
- A Supabase project URL and API key

## Installation

```sh
composer require codewithsushil/supabase-auth
```

## Usage

```php
use Supabase\Auth\AuthClient;

$auth = new AuthClient(
    'https://your-project.supabase.co',
    'your-supabase-api-key',
);

$session = $auth->signInWithPassword([
    'email' => 'user@example.com',
    'password' => 'password',
]);

// Successful auth responses with an access_token establish the client session.
$user = $auth->getUser();
$auth->signOut();
```

The client uses the API key as its bearer token until a session is established.
Use `setSession($accessToken)` to restore a previously saved session, or pass an
`accessToken` argument to user-scoped methods. `refreshSession($refreshToken)`
refreshes the session and stores the returned access token.

## Supported flows

Convenience methods cover sign-up, password/anonymous/OTP/ID-token sign-in,
OTP verification and resend, OAuth and SSO URL creation, sign-out, user
retrieval and updates, password recovery, reauthentication, invitations,
identity linking, admin user management and generated links, and MFA factor
enrollment/challenge/verification. OAuth authorization URLs can be created
with `signInWithOAuth()`; identity linking calls the Auth API and returns its
authorization redirect URL.

Every Auth REST route can also be called directly:

```php
$result = $auth->request(
    'POST',
    'token',
    ['grant_type' => 'refresh_token'],
    ['refresh_token' => $refreshToken],
);
```

`request()` takes the HTTP method, route relative to `/auth/v1`, query
parameters, an optional JSON body, an optional bearer token, and optional
`formParams` for form-encoded endpoints. JSON responses are decoded to arrays;
non-JSON responses are returned as strings. Non-success responses throw
`Supabase\Auth\AuthException`, which exposes the HTTP status as `statusCode`
and the decoded response as `responseBody`.

Admin methods require a Supabase key with the appropriate server-side
permissions. Never expose a service-role key in client-side code.
