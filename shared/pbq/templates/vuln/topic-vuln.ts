import type { PbqTemplate } from '../../types';
import { triage } from './triage';
import { cvssRead } from './cvssRead';
import { credScan } from './credScan';
import { controls } from './controls';

export const templates: PbqTemplate[] = [triage, cvssRead, credScan, controls];
