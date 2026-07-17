const randomIp = () => `10.0.${Math.floor(Math.random() * 20)}.${Math.floor(Math.random() * 250) + 1}`;
const pick = <T>(items: T[]): T => items[Math.floor(Math.random() * items.length)];

export function generateNormalEvent() {
  const services = ['auth-service', 'booking-api', 'payment-api', 'nginx', 'mysql'];
  const service = pick(services);
  const statusCode = pick([200, 200, 201, 204, 400, 404, 500]);
  return {
    timestamp: new Date().toISOString(),
    source: service,
    service,
    host: `${service}-01`,
    sourceType: service === 'nginx' ? 'web' : 'application',
    severity: statusCode >= 500 ? 'error' : statusCode >= 400 ? 'warning' : 'info',
    eventType: service === 'nginx' ? 'web' : 'application',
    outcome: statusCode >= 400 ? 'failure' : 'success',
    sourceIp: randomIp(),
    statusCode,
    url: pick(['/api/login', '/api/bookings', '/api/payments', '/health']),
    message: `${service} processed request with status ${statusCode}`
  };
}

export function generateAttackSequence(type: string) {
  if (type === 'bruteforce') {
    const sourceIp = '185.220.101.42';
    return Array.from({ length: 7 }, (_, index) => ({
      timestamp: new Date(Date.now() + index * 150).toISOString(),
      source: 'auth-service',
      service: 'auth-service',
      host: 'auth-01',
      sourceType: 'application',
      severity: 'warning',
      eventType: 'authentication',
      action: 'login',
      outcome: 'failure',
      user: 'admin',
      sourceIp,
      message: `Failed login for admin from ${sourceIp}`
    }));
  }

  if (type === 'webattack') {
    return [{
      timestamp: new Date().toISOString(),
      source: 'nginx',
      service: 'nginx',
      host: 'web-01',
      sourceType: 'web',
      severity: 'error',
      eventType: 'web',
      outcome: 'failure',
      sourceIp: '45.155.205.17',
      statusCode: 403,
      url: "/products?id=1 UNION SELECT username,password FROM users--",
      message: 'Blocked suspicious SQL injection request'
    }];
  }

  if (type === 'powershell') {
    return [{
      timestamp: new Date().toISOString(),
      source: 'windows-event-log',
      host: 'finance-laptop-07',
      sourceType: 'windows',
      severity: 'critical',
      eventType: 'process',
      outcome: 'success',
      user: 'employee01',
      sourceIp: '10.0.8.25',
      processName: 'powershell.exe',
      message: 'powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA'
    }];
  }

  if (type === 'privilege') {
    return [{
      timestamp: new Date().toISOString(),
      source: 'linux-audit',
      host: 'db-prod-01',
      sourceType: 'linux',
      severity: 'critical',
      eventType: 'iam',
      action: 'role_change',
      outcome: 'success',
      user: 'deploy',
      sourceIp: '10.0.4.11',
      message: 'User deploy added to sudo administrators group'
    }];
  }

  return Array.from({ length: 20 }, generateNormalEvent);
}
