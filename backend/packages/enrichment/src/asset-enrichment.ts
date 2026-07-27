import { loadJsonFile } from './data-loader.js';

export interface AssetRecord {
  hostname: string;
  ip: string[];
  criticality: 'low' | 'medium' | 'high' | 'critical';
  environment: string;
  owner?: string;
  businessService?: string;
  publicFacing: boolean;
}

export interface UserRecord {
  username: string;
  domain: string | null;
  department?: string;
  role?: string;
  privileged: boolean;
  accountStatus: string;
}

export class AssetEnrichmentProvider {
  private readonly assets: AssetRecord[];
  private readonly byHostname = new Map<string, AssetRecord>();
  private readonly byIp = new Map<string, AssetRecord>();

  constructor(dataRoot: string) {
    this.assets = loadJsonFile<AssetRecord[]>(dataRoot, 'assets/assets.json', []);
    for (const asset of this.assets) {
      this.byHostname.set(asset.hostname.toLowerCase(), asset);
      for (const ip of asset.ip) this.byIp.set(ip, asset);
    }
  }

  lookupByHostname(hostname?: string | null): AssetRecord | undefined {
    if (!hostname) return undefined;
    return this.byHostname.get(hostname.toLowerCase());
  }

  lookupByIp(ip?: string | null): AssetRecord | undefined {
    if (!ip) return undefined;
    return this.byIp.get(ip);
  }
}

export class UserEnrichmentProvider {
  private readonly users: UserRecord[];
  private readonly byKey = new Map<string, UserRecord>();

  constructor(dataRoot: string) {
    this.users = loadJsonFile<UserRecord[]>(dataRoot, 'users/users.json', []);
    for (const user of this.users) {
      this.byKey.set(this.key(user.username, user.domain), user);
    }
  }

  private key(username: string, domain?: string | null): string {
    return `${(domain ?? '').toLowerCase()}\\${username.toLowerCase()}`;
  }

  lookup(username?: string | null, domain?: string | null): UserRecord | undefined {
    if (!username) return undefined;
    return this.byKey.get(this.key(username, domain)) ?? this.byKey.get(this.key(username, null));
  }
}
