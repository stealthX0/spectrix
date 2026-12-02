import type { PbqTemplate } from '../../types';
import { nmapBaseline } from './nmapBaseline';
import { scanDetect } from './scanDetect';
import { surface } from './surface';

export const templates: PbqTemplate[] = [nmapBaseline, scanDetect, surface];
