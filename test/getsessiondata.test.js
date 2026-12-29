'use strict';
// Regression tests for getSessionData header parsing (websocket session resolution).
// rawHeaders is a flat [name, value, ...] list; missing or malformed headers must
// resolve to "no session" (null), never an exception.

const test = require('node:test');
const assert = require('node:assert');

const { getSessionData } = require('../open-balena-remote.js');

test('getSessionData returns null (never throws) when the Cookie header is missing', async () => {
  // without a Cookie header the old code decoded rawHeaders[0] — a header NAME;
  // a crafted name with malformed percent-encoding threw URIError
  const rawHeaders = ['X%ZZ', '1', 'Host', '127.0.0.1:10000', 'Upgrade', 'websocket'];
  assert.equal(await getSessionData(rawHeaders), null);
});

test('getSessionData returns null (never throws) on malformed percent-encoding in the Cookie value', async () => {
  const rawHeaders = ['Host', '127.0.0.1:10000', 'Cookie', 'remote.10000=%ZZ'];
  assert.equal(await getSessionData(rawHeaders), null);
});

test('getSessionData returns null (never throws) on empty rawHeaders', async () => {
  assert.equal(await getSessionData([]), null);
});

test('getSessionData returns null when the Host header is missing or has no value', async () => {
  // missing entirely
  assert.equal(await getSessionData(['Cookie', 'remote.10000=abc', 'Upgrade', 'websocket']), null);
  // present as a bare name with no value — old code read host = undefined and threw on host.includes()
  assert.equal(await getSessionData(['Cookie', 'remote.10000=abc', 'Host']), null);
});
