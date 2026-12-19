/** Public customer contract: contains no storage, operator or runtime configuration. */
export const managementOperations = [
  {
    id: 'listUsers',
    method: 'GET',
    path: '/api/v1/users',
    summary: 'List users',
    scope: 'users:read',
    description:
      'Find users by exact email or status. Continue with the next user ID until next is null.',
  },
  {
    id: 'createUser',
    method: 'POST',
    path: '/api/v1/users',
    summary: 'Create a user',
    scope: 'users:write',
    description:
      'Create a pending user. The person verifies their email during first sign-in. An optional initial password is stored securely; email verification is still required before password sign-in. An invitation is a separate operation.',
    body: 'CreateUser',
  },
  {
    id: 'getUser',
    method: 'GET',
    path: '/api/v1/users/{id}',
    summary: 'Read a user',
    scope: 'users:read',
    description: 'Find one user belonging to the workspace that issued the API key.',
  },
  {
    id: 'updateUser',
    method: 'PATCH',
    path: '/api/v1/users/{id}',
    summary: 'Update a profile',
    scope: 'users:write',
    description:
      'Update one or more name fields. The email address and status are unchanged.',
    body: 'UpdateUser',
  },
  {
    id: 'suspendUser',
    method: 'POST',
    path: '/api/v1/users/{id}/suspend',
    summary: 'Suspend a user',
    scope: 'users:suspend',
    description:
      'Suspend sign-in and end the person’s existing access. Workspace administrators are protected.',
  },
  {
    id: 'reactivateUser',
    method: 'POST',
    path: '/api/v1/users/{id}/reactivate',
    summary: 'Reactivate a user',
    scope: 'users:suspend',
    description:
      'Reactivate a suspended person. The result is active if a usable credential exists, otherwise pending. Disabled workspace membership and revoked privileges are not restored.',
  },
  {
    id: 'inviteUser',
    method: 'POST',
    path: '/api/v1/users/{id}/invitation',
    summary: 'Invite a pending user',
    scope: 'users:invite',
    description:
      'Queue an enrollment invitation to the pending person’s workspace email address. A queued response is not confirmation that email was sent. Active, suspended and administrator accounts cannot be invited through this operation.',
    body: 'InviteUser',
  },
  {
    id: 'getUserInvitation',
    method: 'GET',
    path: '/api/v1/users/{id}/invitation',
    summary: 'Read invitation status',
    scope: 'users:invite',
    description:
      'Read the current invitation delivery state without retrieving a setup link or code. Unknown means delivery could not be confirmed; review it before resending.',
  },
  {
    id: 'deleteUser',
    method: 'DELETE',
    path: '/api/v1/users/{id}',
    summary: 'Erase a user',
    scope: 'users:delete',
    description:
      'Permanently erase the person’s profile and end their access. Administrators and directory-managed users are protected. This action cannot be undone.',
  },
  {
    id: 'listGroups',
    method: 'GET',
    path: '/api/v1/groups',
    summary: 'List groups',
    scope: 'groups:read',
    description:
      'Read workspace group metadata with cursor pagination. Membership and rule definitions are not included.',
  },
  {
    id: 'getGroup',
    method: 'GET',
    path: '/api/v1/groups/{id}',
    summary: 'Read a group',
    scope: 'groups:read',
    description: 'Read one workspace group’s public metadata.',
  },
  {
    id: 'listRoles',
    method: 'GET',
    path: '/api/v1/roles',
    summary: 'List roles',
    scope: 'roles:read',
    description: 'Read workspace roles and permission names with cursor pagination.',
  },
  {
    id: 'getRole',
    method: 'GET',
    path: '/api/v1/roles/{id}',
    summary: 'Read a role',
    scope: 'roles:read',
    description:
      'Read one workspace role and its permission names. This operation does not grant or change access.',
  },
  {
    id: 'listGroupMembers',
    method: 'GET',
    path: '/api/v1/groups/{id}/members',
    summary: 'List group members',
    scope: 'groups:read',
    description: 'Read the active members of one group with cursor pagination.',
  },
  {
    id: 'addGroupMember',
    method: 'POST',
    path: '/api/v1/groups/{id}/members',
    summary: 'Add a group member',
    scope: 'groups:write',
    description:
      'Add an active workspace member to a group. Repeating the call is safe. Groups that grant administrative access through their roles, disabled groups and directory-managed groups are refused, as are separation-of-duties conflicts.',
    body: 'GroupMemberInput',
  },
  {
    id: 'removeGroupMember',
    method: 'DELETE',
    path: '/api/v1/groups/{id}/members/{userId}',
    summary: 'Remove a group member',
    scope: 'groups:write',
    description:
      'Remove a person from a group; roles granted only through the group end with it. Repeating the call is safe.',
  },
  {
    id: 'listUserRoles',
    method: 'GET',
    path: '/api/v1/users/{id}/roles',
    summary: 'List a user’s roles',
    scope: 'roles:read',
    description:
      'Read a person’s active roles and whether each was assigned directly, through a group or through another role.',
  },
  {
    id: 'assignUserRole',
    method: 'POST',
    path: '/api/v1/users/{id}/roles',
    summary: 'Assign a role',
    scope: 'roles:write',
    description:
      'Assign a role directly. Only roles whose permissions (including roles they include) are limited to end-user access can be assigned with an API key; administrative roles stay in the portal. Repeating the call is safe.',
    body: 'RoleAssignmentInput',
  },
  {
    id: 'revokeUserRole',
    method: 'DELETE',
    path: '/api/v1/users/{id}/roles/{roleId}',
    summary: 'Revoke a role',
    scope: 'roles:write',
    description:
      'Revoke a direct end-user role assignment. Roles granted through a group or another role are changed at their source. Repeating the call is safe.',
  },
] as const;
export type ManagementOperation = (typeof managementOperations)[number];

const ref = (name: string) => ({ $ref: `#/components/schemas/${name}` });
const json = (schema: unknown) => ({ 'application/json': { schema } });
const text = { type: 'string', maxLength: 100, pattern: '^[^\\u0000-\\u001f\\u007f]*$' };
const profile = { given_name: text, family_name: text, name: text };
const errorResponse = (description: string) => ({
  description,
  content: json(ref('Error')),
});

/** Use the customer's issuer URL; the default is a replaceable documentation example. */
export function createManagementOpenApi(issuer = 'https://login.example.com') {
  const url = new URL(issuer);
  if (
    (url.protocol !== 'https:' &&
      !(
        url.protocol === 'http:' &&
        ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
      )) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  )
    throw new TypeError('Use an HTTPS workspace issuer (HTTP loopback is allowed).');
  const paths: Record<string, Record<string, unknown>> = {};
  for (const operation of managementOperations) {
    const parameters: Record<string, unknown>[] = operation.path.includes('{id}')
      ? [
          {
            name: 'id',
            in: 'path',
            required: true,
            description: operation.path.startsWith('/api/v1/groups')
              ? 'The group ID returned by this workspace.'
              : operation.path.startsWith('/api/v1/roles')
                ? 'The role ID returned by this workspace.'
                : 'The user ID returned by this workspace.',
            schema: { type: 'string', format: 'uuid' },
          },
        ]
      : [];
    for (const [name, description] of [
      ['userId', 'The member’s user ID.'],
      ['roleId', 'The role ID to revoke.'],
    ] as const)
      if (operation.path.includes(`{${name}}`))
        parameters.push({
          name,
          in: 'path',
          required: true,
          description,
          schema: { type: 'string', format: 'uuid' },
        });
    if (operation.id === 'listUsers')
      parameters.push(
        {
          name: 'email',
          in: 'query',
          description: 'Exact email address (case insensitive).',
          schema: { type: 'string' },
        },
        {
          name: 'status',
          in: 'query',
          schema: { type: 'string', enum: ['active', 'pending', 'suspended'] },
        },
        {
          name: 'limit',
          in: 'query',
          schema: { type: 'integer', minimum: 1, maximum: 100, default: 50 },
        },
        {
          name: 'after',
          in: 'query',
          description: 'Use next from the previous page, keeping filters unchanged.',
          schema: { type: 'string', format: 'uuid' },
        },
      );
    if (['listGroups', 'listRoles', 'listGroupMembers'].includes(operation.id))
      parameters.push(
        {
          name: 'limit',
          in: 'query',
          schema: { type: 'integer', minimum: 1, maximum: 100, default: 50 },
        },
        { name: 'after', in: 'query', schema: { type: 'string', format: 'uuid' } },
      );
    const success =
      operation.id === 'listGroupMembers'
        ? 'GroupMembersPage'
        : operation.id === 'addGroupMember'
          ? 'GroupMembership'
          : operation.id === 'removeGroupMember'
            ? 'RemovedGroupMember'
            : ['listUserRoles', 'assignUserRole', 'revokeUserRole'].includes(operation.id)
              ? 'UserRoles'
              : operation.id === 'listGroups'
                ? 'GroupsPage'
                : operation.id === 'getGroup'
                  ? 'Group'
                  : operation.id === 'listRoles'
                    ? 'RolesPage'
                    : operation.id === 'getRole'
                      ? 'Role'
                      : ['inviteUser', 'getUserInvitation'].includes(operation.id)
                        ? 'InvitationStatus'
                        : operation.id === 'listUsers'
                          ? 'UsersPage'
                          : operation.id === 'deleteUser'
                            ? 'DeletedUser'
                            : 'User';
    (paths[operation.path] ??= {})[operation.method.toLowerCase()] = {
      operationId: operation.id,
      summary: operation.summary,
      description: `${operation.description} Required API key permission: ${operation.scope}.`,
      tags: [
        operation.scope.startsWith('groups:')
          ? 'Groups'
          : operation.scope.startsWith('roles:')
            ? 'Roles'
            : 'Users',
      ],
      'x-required-permissions': [operation.scope],
      parameters,
      ...('body' in operation
        ? { requestBody: { required: true, content: json(ref(operation.body)) } }
        : {}),
      responses: {
        [operation.id === 'createUser'
          ? '201'
          : operation.id === 'inviteUser'
            ? '202'
            : '200']: {
          description: 'Successful operation.',
          content: json(ref(success)),
        },
        '400': errorResponse('Invalid parameters, body or profile fields.'),
        '401': {
          ...errorResponse('The API key is missing, invalid, expired or revoked.'),
          headers: { 'WWW-Authenticate': { schema: { type: 'string' } } },
        },
        '403': errorResponse(
          'Missing permission, protected administrator or unavailable workspace access.',
        ),
        '404': errorResponse('The user does not exist in this workspace.'),
        '405': errorResponse('The method is not supported by this route.'),
        '409': errorResponse(
          'Duplicate email, directory-managed user, or configured plan/usage restriction.',
        ),
        '413': errorResponse('JSON body exceeds 16 KiB.'),
        '415': errorResponse('Send a JSON body as application/json.'),
        '422': errorResponse(
          'The initial password is invalid or refused by the workspace password policy.',
        ),
        '429': {
          ...errorResponse('Request limit exceeded. Wait before retrying.'),
          headers: {
            'Retry-After': {
              schema: { type: 'string' },
              description: 'Seconds to wait before retrying.',
            },
          },
        },
        '503': errorResponse('The operation is temporarily unavailable.'),
      },
    };
  }
  return {
    openapi: '3.1.0',
    info: {
      title: 'Oxigen Auth workspace management API',
      version: '1.0.0',
      description:
        'Manage users from your server using a workspace application API key. Keys are not OAuth access tokens. Keep keys in your server secret store; use the least permissions needed. All requests are isolated to the issuing workspace.',
    },
    servers: [{ url: url.href.replace(/\/$/, '') }],
    security: [{ managementApiKey: [] }],
    tags: [
      { name: 'Users', description: 'User profile and lifecycle operations.' },
      { name: 'Groups', description: 'Workspace groups and their members.' },
      {
        name: 'Roles',
        description: 'Workspace roles, permission names and end-user role assignments.',
      },
    ],
    paths,
    components: {
      securitySchemes: {
        managementApiKey: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'Oxigen application API key',
          description:
            'Authorization: Bearer <API_KEY>. The X-API-Key header is also accepted; do not send both. Issue a least-privileged key in Applications → Management API keys.',
        },
      },
      schemas: {
        Group: {
          type: 'object',
          additionalProperties: false,
          required: ['id', 'slug', 'name', 'description', 'enabled', 'created_at'],
          properties: {
            id: { type: 'string', format: 'uuid' },
            slug: { type: 'string' },
            name: { type: 'string' },
            description: { type: 'string' },
            enabled: { type: 'boolean' },
            created_at: { type: 'string', format: 'date-time' },
          },
        },
        Role: {
          type: 'object',
          additionalProperties: false,
          required: ['id', 'key', 'label', 'enabled', 'permissions'],
          properties: {
            id: { type: 'string', format: 'uuid' },
            key: { type: 'string' },
            label: { type: 'string' },
            enabled: { type: 'boolean' },
            permissions: { type: 'array', items: { type: 'string' } },
          },
        },
        GroupMemberInput: {
          type: 'object',
          additionalProperties: false,
          required: ['user_id'],
          properties: { user_id: { type: 'string', format: 'uuid' } },
        },
        GroupMembership: {
          type: 'object',
          additionalProperties: false,
          required: ['group_id', 'user_id'],
          properties: {
            group_id: { type: 'string', format: 'uuid' },
            user_id: { type: 'string', format: 'uuid' },
          },
        },
        RemovedGroupMember: {
          type: 'object',
          additionalProperties: false,
          required: ['group_id', 'user_id', 'removed'],
          properties: {
            group_id: { type: 'string', format: 'uuid' },
            user_id: { type: 'string', format: 'uuid' },
            removed: { const: true },
          },
        },
        GroupMembersPage: {
          type: 'object',
          additionalProperties: false,
          required: ['members', 'next'],
          properties: {
            members: {
              type: 'array',
              maxItems: 100,
              items: {
                type: 'object',
                additionalProperties: false,
                required: ['user_id', 'email'],
                properties: {
                  user_id: { type: 'string', format: 'uuid' },
                  email: { type: 'string', format: 'email' },
                },
              },
            },
            next: { type: ['string', 'null'], format: 'uuid' },
          },
        },
        RoleAssignmentInput: {
          type: 'object',
          additionalProperties: false,
          required: ['role_id'],
          properties: { role_id: { type: 'string', format: 'uuid' } },
        },
        UserRoles: {
          type: 'object',
          additionalProperties: false,
          required: ['roles'],
          properties: {
            roles: {
              type: 'array',
              items: {
                type: 'object',
                additionalProperties: false,
                required: ['id', 'key', 'label', 'enabled', 'source', 'expires_at'],
                properties: {
                  id: { type: 'string', format: 'uuid' },
                  key: { type: 'string' },
                  label: { type: 'string' },
                  enabled: { type: 'boolean' },
                  source: { type: 'string', enum: ['direct', 'group', 'role'] },
                  expires_at: { type: ['string', 'null'], format: 'date-time' },
                },
              },
            },
          },
        },
        GroupsPage: {
          type: 'object',
          required: ['groups', 'next'],
          properties: {
            groups: { type: 'array', maxItems: 100, items: ref('Group') },
            next: { type: ['string', 'null'], format: 'uuid' },
          },
        },
        RolesPage: {
          type: 'object',
          required: ['roles', 'next'],
          properties: {
            roles: { type: 'array', maxItems: 100, items: ref('Role') },
            next: { type: ['string', 'null'], format: 'uuid' },
          },
        },
        User: {
          type: 'object',
          additionalProperties: false,
          required: [
            'id',
            'email',
            'email_verified',
            'status',
            'given_name',
            'family_name',
            'name',
            'directory_managed',
            'created_at',
          ],
          properties: {
            id: { type: 'string', format: 'uuid' },
            email: { type: 'string', format: 'email' },
            email_verified: { type: 'boolean' },
            status: {
              type: 'string',
              enum: ['active', 'pending', 'suspended', 'deprovisioned'],
            },
            given_name: { type: 'string' },
            family_name: { type: 'string' },
            name: { type: 'string' },
            directory_managed: { type: 'boolean' },
            created_at: { type: 'string', format: 'date-time' },
          },
        },
        UsersPage: {
          type: 'object',
          additionalProperties: false,
          required: ['users', 'next'],
          properties: {
            users: { type: 'array', maxItems: 100, items: ref('User') },
            next: {
              type: ['string', 'null'],
              format: 'uuid',
              description: 'Pass this value as after; null ends the listing.',
            },
          },
        },
        CreateUser: {
          type: 'object',
          additionalProperties: false,
          required: ['email'],
          properties: {
            email: { type: 'string', format: 'email', maxLength: 191 },
            password: {
              type: 'string',
              format: 'password',
              writeOnly: true,
              minLength: 15,
              maxLength: 1024,
              description:
                'Optional initial password: at least15 characters and at most1024 UTF-8 bytes. Email remains unverified. Supply this only from trusted server code.',
            },
            ...profile,
          },
        },
        InviteUser: {
          type: 'object',
          additionalProperties: false,
          properties: {
            locale: {
              type: 'string',
              enum: ['en', 'fr', 'de', 'es', 'tr', 'ja', 'zh'],
              default: 'en',
            },
          },
        },
        InvitationStatus: {
          type: 'object',
          additionalProperties: false,
          required: ['user_id', 'state', 'last_sent_at', 'attempts'],
          properties: {
            user_id: { type: 'string', format: 'uuid' },
            state: {
              type: 'string',
              enum: ['queued', 'sending', 'sent', 'failed', 'unknown'],
            },
            last_sent_at: { type: ['string', 'null'], format: 'date-time' },
            attempts: { type: 'integer', minimum: 0 },
          },
        },
        UpdateUser: {
          type: 'object',
          additionalProperties: false,
          minProperties: 1,
          properties: profile,
        },
        DeletedUser: {
          type: 'object',
          additionalProperties: false,
          required: ['id', 'deleted'],
          properties: {
            id: { type: 'string', format: 'uuid' },
            deleted: { const: true },
          },
        },
        Error: {
          type: 'object',
          required: ['error'],
          properties: {
            error: { type: 'string' },
            error_description: { type: 'string' },
          },
        },
      },
    },
  };
}

const quote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`;

/** Generate a terminal command, keeping credentials entirely outside the web page. */
export function managementCurl(input: {
  operationId: string;
  issuer: string;
  id?: string;
  userId?: string;
  roleId?: string;
  query?: Record<string, string>;
  body?: string;
}) {
  const operation = managementOperations.find((value) => value.id === input.operationId);
  if (!operation) throw new TypeError('Choose a supported operation.');
  const issuer = createManagementOpenApi(input.issuer).servers[0]!.url;
  let path: string = operation.path;
  if (path.includes('{id}')) {
    if (
      !/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(
        input.id ?? '',
      )
    )
      throw new TypeError('Enter a valid user ID from your workspace.');
    path = path.replace('{id}', input.id!);
  }
  for (const name of ['userId', 'roleId'] as const)
    if (path.includes(`{${name}}`)) {
      const value = input[name];
      if (
        !/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(
          value ?? '',
        )
      )
        throw new TypeError(
          name === 'userId' ? 'Enter a valid member user ID.' : 'Enter a valid role ID.',
        );
      path = path.replace(`{${name}}`, value!);
    }
  const url = new URL(issuer + path);
  for (const [key, value] of Object.entries(input.query ?? {})) {
    if (!value) continue;
    if (
      !['listUsers', 'listGroups', 'listRoles', 'listGroupMembers'].includes(
        operation.id,
      ) ||
      !(
        operation.id === 'listUsers'
          ? ['email', 'status', 'limit', 'after']
          : ['limit', 'after']
      ).includes(key)
    )
      throw new TypeError('Unsupported query parameter.');
    if (
      key === 'limit' &&
      (!/^\d{1,3}$/.test(value) || Number(value) < 1 || Number(value) > 100)
    )
      throw new TypeError('Page size must be 1 to 100.');
    if (
      key === 'after' &&
      !/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(
        value,
      )
    )
      throw new TypeError('Continue after a valid user ID.');
    if (key === 'status' && !['active', 'pending', 'suspended'].includes(value))
      throw new TypeError('Choose a supported status.');
    url.searchParams.set(key, value);
  }
  const lines = [
    `curl --silent --show-error --fail-with-body --globoff --proto ${quote(url.protocol === 'https:' ? '=https' : '=http')}`,
    `  --request ${operation.method}`,
    `  --url ${quote(url.href)}`,
    '  --header "Authorization: Bearer ${AUTH_API_KEY:?Set AUTH_API_KEY in your shell}"',
    "  --header 'Accept: application/json'",
  ];
  if ('body' in operation) {
    let body: Record<string, unknown>;
    try {
      const value: unknown = JSON.parse(input.body ?? '');
      if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error();
      body = value as Record<string, unknown>;
    } catch {
      throw new TypeError('Enter a JSON object for the request body.');
    }
    if (Object.hasOwn(body, 'password'))
      throw new TypeError(
        'Set an initial password in your server SDK; keep credentials out of this builder.',
      );
    const allowed =
      operation.id === 'addGroupMember'
        ? ['user_id']
        : operation.id === 'assignUserRole'
          ? ['role_id']
          : operation.id === 'inviteUser'
            ? ['locale']
            : operation.id === 'createUser'
              ? ['email', 'given_name', 'family_name', 'name']
              : ['given_name', 'family_name', 'name'];
    if (
      (operation.id !== 'inviteUser' && !Object.keys(body).length) ||
      Object.entries(body).some(
        ([key, value]) =>
          !allowed.includes(key) ||
          typeof value !== 'string' ||
          value.length > (key === 'email' ? 191 : 100) ||
          ((key === 'user_id' || key === 'role_id') &&
            !/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(
              value,
            )) ||
          /[\u0000-\u001f\u007f]/.test(value),
      )
    )
      throw new TypeError('Use the supported text fields shown in the schema.');
    if (
      operation.id === 'inviteUser' &&
      body.locale !== undefined &&
      !['en', 'fr', 'de', 'es', 'tr', 'ja', 'zh'].includes(String(body.locale))
    )
      throw new TypeError('Choose a supported invitation language.');
    if (
      operation.id === 'createUser' &&
      (typeof body.email !== 'string' ||
        !/^[^\s@]+@[^\s@.]+(\.[^\s@.]+)+$/.test(body.email))
    )
      throw new TypeError('A valid email is required.');
    lines.push(
      "  --header 'Content-Type: application/json'",
      `  --data-raw ${quote(JSON.stringify(body))}`,
    );
  }
  return lines.join(' \\\n');
}
