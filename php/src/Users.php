<?php

declare(strict_types=1);

namespace Oxigen\Auth;

/** Workspace users through the management API. */
final class Users
{
    public function __construct(private readonly Oxigen $client)
    {
    }

    private static function id(string $value): string
    {
        if (!preg_match('/^[0-9a-f-]{36}$/', $value)) {
            throw new OxigenException('configuration_error', 'User IDs are UUIDs.');
        }
        return $value;
    }

    public function list(?string $email = null, ?string $status = null, ?int $limit = null, ?string $after = null): array
    {
        $query = array_filter(['email' => $email, 'status' => $status, 'limit' => $limit, 'after' => $after], static fn ($value) => $value !== null);
        return $this->client->call('GET', '/users' . ($query ? '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986) : ''));
    }

    public function findByEmail(string $email): ?array
    {
        return $this->list($email, null, 1)['users'][0] ?? null;
    }

    public function get(string $id): array
    {
        return $this->client->call('GET', '/users/' . self::id($id));
    }

    public function create(string $email, ?string $givenName = null, ?string $familyName = null): array
    {
        return $this->client->call('POST', '/users', array_filter(['email' => $email, 'given_name' => $givenName, 'family_name' => $familyName], static fn ($value) => $value !== null));
    }

    public function update(string $id, array $changes): array
    {
        return $this->client->call('PATCH', '/users/' . self::id($id), array_intersect_key($changes, array_flip(['given_name', 'family_name', 'name'])));
    }

    public function suspend(string $id): array
    {
        return $this->client->call('POST', '/users/' . self::id($id) . '/suspend');
    }

    public function reactivate(string $id): array
    {
        return $this->client->call('POST', '/users/' . self::id($id) . '/reactivate');
    }

    public function delete(string $id): array
    {
        return $this->client->call('DELETE', '/users/' . self::id($id));
    }
}
