import type { PbqTemplate } from '../../types';
import { accessLog } from './accessLog';
import { remediation } from './remediation';

export const templates: PbqTemplate[] = [accessLog, remediation];
