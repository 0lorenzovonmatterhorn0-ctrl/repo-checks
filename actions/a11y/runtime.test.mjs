import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyRuntime } from './runtime.mjs';

function engine(title = 'ZZ runtime', failures = {}) {
  const state = { launches: 0, closes: 0, pages: 0 };
  const failAt = stage => { if (failures[stage]) throw failures[stage]; };
  return { state, async launch() {
    state.launches++;
    failAt('launch');
    return { async newPage() {
      state.pages++;
      failAt('newPage');
      return {
        async setContent() { failAt('setContent'); },
        async title() { failAt('title'); return title; },
      };
    }, async close() { state.closes++; } };
  } };
}
test('preflight launches and closes every engine and checks rendered content', async () => {
  const chromium = engine(), webkit = engine();
  assert.deepEqual(await verifyRuntime({ chromium, webkit }), { schema_version: 1, status: 'pass', engines: 2 });
  for (const type of [chromium, webkit]) assert.deepEqual(type.state, { launches: 1, closes: 1, pages: 1 });
});
test('missing browser or dependency fails closed', async () => {
  await assert.rejects(verifyRuntime({ chromium: { async launch() { throw new Error('ZZ missing'); } } }));
});
test('bad render fails closed and still closes the browser', async () => {
  const chromium = engine('ZZ broken');
  await assert.rejects(verifyRuntime({ chromium }));
  assert.equal(chromium.state.closes, 1);
});

test('a later engine that fails to launch does not hide failure or repeat cleanup', async () => {
  const launchFailure = new Error('ZZ later launch failed');
  const chromium = engine();
  const webkit = engine(undefined, { launch: launchFailure });
  await assert.rejects(verifyRuntime({ chromium, webkit }), error => error === launchFailure);
  assert.deepEqual(chromium.state, { launches: 1, closes: 1, pages: 1 });
  assert.deepEqual(webkit.state, { launches: 1, closes: 0, pages: 0 });
});

test('a later page setup or verification failure closes both opened browsers once', async t => {
  for (const stage of ['newPage', 'setContent', 'title']) {
    await t.test(stage, async () => {
      const failure = new Error(`ZZ ${stage} failed`);
      const chromium = engine();
      const webkit = engine(undefined, { [stage]: failure });
      await assert.rejects(verifyRuntime({ chromium, webkit }), error => error === failure);
      for (const type of [chromium, webkit]) {
        assert.deepEqual(type.state, { launches: 1, closes: 1, pages: 1 });
      }
    });
  }
});
