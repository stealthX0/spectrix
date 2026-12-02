import type { PbqTemplate } from '../../types';
import { accessLog } from './accessLog';
import { remediation } from './remediation';
import { idor } from './idor';

export const templates: PbqTemplate[] = [accessLog, remediation, idor];
