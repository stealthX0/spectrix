import type { PbqTemplate } from '../../types';
import { psPersistence } from './psPersistence';
import { servicePersist } from './servicePersist';
import { procTree } from './procTree';
import { kerberoast } from './kerberoast';
import { lolbin } from './lolbin';

export const templates: PbqTemplate[] = [psPersistence, servicePersist, procTree, kerberoast, lolbin];
