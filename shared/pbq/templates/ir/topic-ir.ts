import type { PbqTemplate } from '../../types';
import { patientZero } from './patientZero';
import { cloudAccount } from './cloudAccount';
import { metrics } from './metrics';
import { dlp } from './dlp';

export const templates: PbqTemplate[] = [patientZero, cloudAccount, metrics, dlp];
