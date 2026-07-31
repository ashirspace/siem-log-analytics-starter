export interface SeedEnv {
  tenantName?: string;
  adminEmail?: string;
  adminPassword?: string;
  adminDisplayName?: string;
}

export function getMissingSeedEnvVars(env: SeedEnv): string[] {
  return [
    ['SEED_TENANT_NAME', env.tenantName],
    ['SEED_ADMIN_EMAIL', env.adminEmail],
    ['SEED_ADMIN_PASSWORD', env.adminPassword],
    ['SEED_ADMIN_DISPLAY_NAME', env.adminDisplayName]
  ]
    .filter(([, value]) => !value)
    .map(([name]) => name as string);
}