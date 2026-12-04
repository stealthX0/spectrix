import type { PbqTemplate } from '../../types';
import { triage } from './triage';
import { cvssRead } from './cvssRead';
import { credScan } from './credScan';
import { controls } from './controls';
import { cloud } from './cloud';

export const templates: PbqTemplate[] = [triage, cvssRead, credScan, controls, cloud];
