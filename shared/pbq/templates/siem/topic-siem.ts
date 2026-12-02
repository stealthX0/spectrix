import type { PbqTemplate } from '../../types';
import { authAttack } from './authAttack';
import { beacon } from './beacon';

export const templates: PbqTemplate[] = [authAttack, beacon];
