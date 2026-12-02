import type { PbqTemplate } from '../../types';
import { psPersistence } from './psPersistence';
import { servicePersist } from './servicePersist';
import { procTree } from './procTree';

export const templates: PbqTemplate[] = [psPersistence, servicePersist, procTree];
