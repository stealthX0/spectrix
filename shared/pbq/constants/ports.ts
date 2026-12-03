/** Well-known ports with Nmap service names, checked against Nmap's nmap-services file (December 2026). */
export interface PortConst { port: number; proto: 'tcp' | 'udp'; service: string; insecure?: string; secure?: string }

export const PORTS: readonly PortConst[] = [
  { port: 21, proto: 'tcp', service: 'ftp', insecure: 'FTP sends credentials and data in clear text', secure: 'SFTP or FTPS' },
  { port: 22, proto: 'tcp', service: 'ssh' },
  { port: 23, proto: 'tcp', service: 'telnet', insecure: 'Telnet sends credentials and sessions in clear text', secure: 'SSH' },
  { port: 25, proto: 'tcp', service: 'smtp' },
  { port: 53, proto: 'udp', service: 'domain' },
  { port: 69, proto: 'udp', service: 'tftp', insecure: 'TFTP has no authentication at all', secure: 'SFTP or FTPS' },
  { port: 80, proto: 'tcp', service: 'http' },
  { port: 123, proto: 'udp', service: 'ntp' },
  { port: 135, proto: 'tcp', service: 'msrpc' },
  { port: 139, proto: 'tcp', service: 'netbios-ssn' },
  { port: 161, proto: 'udp', service: 'snmp', insecure: 'SNMP v1/v2c uses clear-text community strings', secure: 'SNMPv3 with authPriv' },
  { port: 389, proto: 'tcp', service: 'ldap' },
  { port: 443, proto: 'tcp', service: 'https' },
  { port: 445, proto: 'tcp', service: 'microsoft-ds' },
  { port: 636, proto: 'tcp', service: 'ldapssl' },
  { port: 1433, proto: 'tcp', service: 'ms-sql-s' },
  { port: 3306, proto: 'tcp', service: 'mysql' },
  { port: 3389, proto: 'tcp', service: 'ms-wbt-server' },
  { port: 5432, proto: 'tcp', service: 'postgresql' },
  { port: 5900, proto: 'tcp', service: 'vnc' },
  { port: 8080, proto: 'tcp', service: 'http-proxy' },
];
export const portInfo = (port: number) => PORTS.find((p) => p.port === port);
