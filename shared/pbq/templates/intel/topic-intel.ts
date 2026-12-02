import type { PbqTemplate } from '../../types';
import { attackMap } from './attackMap';
import { feedTriage } from './feedTriage';
import { actors } from './actors';

export const templates: PbqTemplate[] = [attackMap, feedTriage, actors];
