// Execute the production-generated script, not a hand-written substitute.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';

const messages = [], originalResult = { marker: 'original-fetch-result', status: 200,
  url: 'http://allowed.fixture/echo', headers: new Map(), clone: () => ({ text: async () => 'fixture-response' }) };
const context = { URL, location: new URL('http://allowed.fixture/page'),
  fetch: async () => originalResult, navigator: {},
  console: { log() {}, info() {}, warn() {}, error() {} },
  XMLHttpRequest: class { open() {} send() {} setRequestHeader() {} addEventListener() {} },
  webkit: { messageHandlers: { __iosdecrypthub_net_probe_v1: { postMessage: value => messages.push(value) } } },
};
context.window = context;
vm.runInNewContext(await readFile(process.argv[2], 'utf8'), context, { timeout: 1000 });
const returned = await context.fetch('/echo');
context.console.log('OWN_WEBKIT_FIXTURE');
assert.equal(returned, originalResult, 'instrumentation must preserve the actual fetch return value');
assert.equal(messages.filter(m => m.kind === 'fetch.request').length, 1,
  'an installed script must not retain the old allow/deny configuration');
assert.equal(messages.find(m => m.kind === 'fetch.request').url, 'http://allowed.fixture/echo');
assert.equal(messages.find(m => m.kind === 'console').url, 'http://allowed.fixture/page');
console.log('PASS production WebKit JS: no baked policy; relative/document URLs normalized; original fetch return unchanged');
