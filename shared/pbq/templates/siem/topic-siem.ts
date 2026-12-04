import type { PbqTemplate } from '../../types';
import { authAttack } from './authAttack';
import { beacon } from './beacon';
import { dnsTunnel } from './dnsTunnel';
import { honeypot } from './honeypot';
import { resource } from './resource';

export const templates: PbqTemplate[] = [authAttack, beacon, dnsTunnel, resource, honeypot];
