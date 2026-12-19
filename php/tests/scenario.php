<?php

// SDK conformance scenario (run by tests/security/server-sdks.test.ts against a mock issuer).
declare(strict_types=1);

require __DIR__ . '/../src/OxigenException.php';
require __DIR__ . '/../src/Users.php';
require __DIR__ . '/../src/Oxigen.php';

use Oxigen\Auth\Oxigen;
use Oxigen\Auth\OxigenException;

$issuer = getenv('OXIGEN_TEST_ISSUER');
$client = new Oxigen($issuer, 'oxa_sdk_client', 'oxs_sdk_secret', getenv('OXIGEN_TEST_API_KEY'), 'https://api.example.test/orders');
$codeOf = static function (callable $call): ?string {
    try {
        $call();
        return 'no error';
    } catch (OxigenException $error) {
        return $error->errorCode === 'api_error' ? $error->apiError : $error->errorCode;
    }
};
$result = [];
$result['metadataIssuer'] = $client->metadata()['issuer'] === $issuer;
$token = $client->clientCredentials('https://api.example.test/orders', ['orders:read'])['access_token'];
$result['clientCredentialsSub'] = $client->verifyAccessToken($token, null, ['orders:read'])['sub'];
$result['forged'] = $codeOf(fn () => $client->verifyAccessToken(getenv('OXIGEN_TEST_FORGED')));
$result['otherAudience'] = $codeOf(fn () => $client->verifyAccessToken(getenv('OXIGEN_TEST_OTHER_AUDIENCE')));
$result['expired'] = $codeOf(fn () => $client->verifyAccessToken(getenv('OXIGEN_TEST_EXPIRED')));
$result['missingScope'] = $codeOf(fn () => $client->verifyAccessToken($token, null, ['orders:write']));

[$url, $transaction] = $client->authorizationUrl('https://app.example.test/callback');
$callback = json_decode(file_get_contents(str_replace('/auth?', '/test/authorize?', $url)), true)['callback'];
$result['badState'] = $codeOf(fn () => $client->handleCallback(str_replace($transaction['state'], 'forged-state', $callback), $transaction));
$login = $client->handleCallback($callback, $transaction);
$result['loginSub'] = $login['claims']['sub'];
$result['loginEmail'] = $login['claims']['email'];
$result['refreshed'] = !empty($client->refresh($login['refresh_token'])['access_token']);
$client->revoke($login['access_token'], 'access_token');
$result['revoked'] = true;

$created = $client->users->create('grace@example.test', 'Grace');
$result['userCreated'] = $created['status'];
$result['userFound'] = ($client->users->findByEmail('grace@example.test')['id'] ?? null) === $created['id'];
$result['userSuspended'] = $client->users->suspend($created['id'])['status'];
$result['duplicate'] = $codeOf(fn () => $client->users->create('grace@example.test'));
$result['userDeleted'] = $client->users->delete($created['id'])['deleted'] === true;
$bad = new Oxigen($issuer, null, null, 'oxk_' . str_repeat('b2', 12) . '_' . str_repeat('Z', 43));
try {
    $bad->users->list();
    $result['unauthorized'] = 0;
} catch (OxigenException $error) {
    $result['unauthorized'] = $error->status;
}
echo json_encode($result), "\n";
