import type { PbqTemplate } from '../../types';
import { authAttack } from './authAttack';
import { beacon } from './beacon';
import { dnsTunnel } from './dnsTunnel';

export const templates: PbqTemplate[] = [authAttack, beacon, dnsTunnel];
