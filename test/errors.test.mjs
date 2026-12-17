import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ERR_USAGE, ERR_POLICY, ERR_UNIT, ERR_REQUEST,
  UsageError, PolicyError, UnitError, RequestError,
} from '../src/errors.mjs';

test('errors：四类错误的 name 与 code', () => {
  assert.equal(ERR_USAGE, 'ERR_USAGE');
  assert.equal(ERR_POLICY, 'ERR_POLICY');
  assert.equal(ERR_UNIT, 'ERR_UNIT');
  assert.equal(ERR_REQUEST, 'ERR_REQUEST');
  const cases = [
    [UsageError, 'UsageError', ERR_USAGE],
    [PolicyError, 'PolicyError', ERR_POLICY],
    [UnitError, 'UnitError', ERR_UNIT],
    [RequestError, 'RequestError', ERR_REQUEST],
  ];
  for (const [Ctor, name, code] of cases) {
    const e = new Ctor('出错了');
    assert.equal(e instanceof Error, true, name);
    assert.equal(e instanceof Ctor, true, name);
    assert.equal(e.name, name);
    assert.equal(e.code, code);
    assert.equal(e.message, '出错了');
  }
  // 四类错误互不继承
  assert.equal(new UsageError('x') instanceof PolicyError, false);
  assert.equal(new PolicyError('x') instanceof UnitError, false);
  assert.equal(new UnitError('x') instanceof RequestError, false);
  assert.equal(new RequestError('x') instanceof UsageError, false);
});
