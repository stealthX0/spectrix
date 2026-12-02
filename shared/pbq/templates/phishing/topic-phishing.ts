import type { PbqTemplate } from '../../types';
import { headerScope } from './headerScope';
import { attachments } from './attachments';
import { urls } from './urls';

export const templates: PbqTemplate[] = [headerScope, attachments, urls];
