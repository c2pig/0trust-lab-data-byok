import { startLabServer } from '@c2pig/lab-runtime';
import { createCloudRunApp } from './app';

startLabServer(() => createCloudRunApp(), { labName: 'data-byok' });
