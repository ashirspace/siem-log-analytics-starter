export const SQLI_PATTERN = /(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'1'\s*=\s*'1|--\s*$|;\s*drop\s+table\b)/i;
export const XSS_PATTERN = /(<script[\s>]|javascript:|onerror\s*=|onload\s*=|<img[^>]+onerror)/i;
export const TRAVERSAL_PATTERN = /(\.\.\/){2,}|\.\.\\{2,}|%2e%2e%2f|%2e%2e\//i;
export const COMMAND_INJECTION_PATTERN = /(;\s*(cat|ls|whoami|id|uname)\b|\|\s*(cat|ls|whoami|nc|bash|sh)\b|`.*`|\$\([^)]+\))/i;
export const JNDI_PATTERN = /\$\{jndi:(ldap|rmi|dns|https?):\/\//i;

export const ENCODED_POWERSHELL_PATTERN = /-enc(odedcommand)?\b|frombase64string/i;
export const POWERSHELL_DOWNLOAD_EXEC_PATTERN =
  /(downloadstring|downloadfile|invoke-webrequest|invoke-expression|iwr\s|iex\s).{0,80}(http:\/\/|https:\/\/)|curl\s+.*\|\s*(bash|sh)\b|wget\s+.*\|\s*(bash|sh)\b/i;

export const MALWARE_KEYWORD_PATTERN = /\b(malware|ransomware|trojan|c2\s+beacon|command\s+and\s+control)\b/i;

export const PRIV_GROUP_CHANGE_PATTERN = /(add(ed)?\s+to\s+(admin|administrators|sudo|domain admins)|sudoers|administrator\s+granted)/i;
export const LOCAL_ADMIN_CREATED_PATTERN = /(new\s+local\s+admin|administrator\s+account\s+created|useradd.*-g\s+sudo)/i;
