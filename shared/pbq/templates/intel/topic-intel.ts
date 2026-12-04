import type { PbqTemplate } from '../../types';
import { attackMap } from './attackMap';
import { feedTriage } from './feedTriage';
import { actors } from './actors';
import { attribution } from './attrib';
import { hunt } from './hunt';

export const templates: PbqTemplate[] = [attackMap, feedTriage, actors, attribution, hunt];
