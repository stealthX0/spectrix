import type { PbqTemplate } from '../../types';
import { nmapBaseline } from './nmapBaseline';
import { scanDetect } from './scanDetect';
import { surface } from './surface';
import { otScan } from './ot';

export const templates: PbqTemplate[] = [nmapBaseline, scanDetect, surface, otScan];
