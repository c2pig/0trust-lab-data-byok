import {
  createBaseLabApp,
  verifyRouterSecret,
  type BaseCloudRunEnv,
  type StateStore
} from '@c2pig/lab-runtime';
import {
  onRequestPost as tokenizePost,
  type DataByokEnv
} from './routes/tokenize';

export { verifyRouterSecret };

export interface CloudRunEnv extends DataByokEnv, BaseCloudRunEnv {}

export function createCloudRunApp(options?: {
  env?: CloudRunEnv;
  kv?: StateStore;
}) {
  return createBaseLabApp<CloudRunEnv>({
    labSlug: 'data-byok',
    env: options?.env,
    kv: options?.kv,
    registerRoutes: (app, wrap) => {
      app.post('/api/data-byok/tokenize', wrap(tokenizePost));
    }
  });
}
