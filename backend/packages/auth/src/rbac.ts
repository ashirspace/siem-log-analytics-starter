export const ROLES = [
  'super_admin',
  'security_admin',
  'soc_manager',
  'soc_analyst',
  'read_only',
  'integration_service'
] as const;

export type Role = (typeof ROLES)[number];

export type Permission =
  | 'events:read'
  | 'events:ingest'
  | 'alerts:read'
  | 'alerts:write'
  | 'incidents:read'
  | 'incidents:write'
  | 'rules:read'
  | 'rules:write'
  | 'rules:approve'
  | 'reports:read'
  | 'reports:generate'
  | 'users:manage'
  | 'settings:manage'
  | 'sources:manage'
  | 'connectors:read'
  | 'connectors:create'
  | 'connectors:update'
  | 'connectors:delete'
  | 'connectors:execute'
  | 'audit:read';

const rolePermissions: Record<Role, Permission[]> = {
  super_admin: [
    'events:read',
    'events:ingest',
    'alerts:read',
    'alerts:write',
    'incidents:read',
    'incidents:write',
    'rules:read',
    'rules:write',
    'rules:approve',
    'reports:read',
    'reports:generate',
    'users:manage',
    'settings:manage',
    'sources:manage',
    'connectors:read',
    'connectors:create',
    'connectors:update',
    'connectors:delete',
    'connectors:execute',
    'audit:read'
  ],
  security_admin: [
    'events:read',
    'alerts:read',
    'alerts:write',
    'incidents:read',
    'incidents:write',
    'rules:read',
    'rules:write',
    'rules:approve',
    'reports:read',
    'reports:generate',
    'settings:manage',
    'sources:manage',
    'connectors:read',
    'connectors:create',
    'connectors:update',
    'connectors:delete',
    'connectors:execute',
    'audit:read'
  ],
  soc_manager: [
    'events:read',
    'alerts:read',
    'alerts:write',
    'incidents:read',
    'incidents:write',
    'rules:read',
    'reports:read',
    'reports:generate',
    'sources:manage',
    'connectors:read',
    'connectors:create',
    'connectors:update',
    'connectors:execute',
    'audit:read'
  ],
  soc_analyst: [
    'events:read',
    'alerts:read',
    'alerts:write',
    'incidents:read',
    'incidents:write',
    'rules:read',
    'reports:read',
    'connectors:read',
    'connectors:execute'
  ],
  read_only: ['events:read', 'alerts:read', 'incidents:read', 'rules:read', 'reports:read', 'connectors:read'],
  integration_service: ['events:ingest']
};

export function hasPermission(role: Role, permission: Permission): boolean {
  return rolePermissions[role]?.includes(permission) ?? false;
}

export function permissionsForRole(role: Role): Permission[] {
  return rolePermissions[role] ?? [];
}
