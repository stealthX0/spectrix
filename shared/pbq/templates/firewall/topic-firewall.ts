import type { PbqTemplate } from '../../types';
import { ruleFix } from './ruleFix';
import { egress } from './egress';
import { segmentDesign } from './segmentDesign';

export const templates: PbqTemplate[] = [ruleFix, egress, segmentDesign];
