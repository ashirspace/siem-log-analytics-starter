import { loadJsonFile } from './data-loader.js';

export interface MitreTechniqueInfo {
  name: string;
  tactic: string;
}

export interface MitreMap {
  version: string;
  techniques: Record<string, MitreTechniqueInfo>;
}

/** Local, versioned MITRE ATT&CK technique lookup (spec §12 "local MITRE mapping",
 * §14 "MITRE ATT&CK mappings stored as versioned local files"). */
export class MitreLookup {
  private readonly map: MitreMap;

  constructor(dataRoot: string) {
    this.map = loadJsonFile<MitreMap>(dataRoot, 'mitre/technique-map.json', { version: '0.0.0', techniques: {} });
  }

  get version(): string {
    return this.map.version;
  }

  lookup(techniqueId: string): MitreTechniqueInfo | undefined {
    return this.map.techniques[techniqueId];
  }
}
