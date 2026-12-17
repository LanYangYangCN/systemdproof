// 四类错误：用法错误 / 策略不合法 / 渲染出的 unit 清单不合法 / 访问请求不合法。
// 四者都映射到退出码 2（不是「策略有问题」的 1 或 3），调用方可以按 code 区分来源。
export const ERR_USAGE = 'ERR_USAGE';
export const ERR_POLICY = 'ERR_POLICY';
export const ERR_UNIT = 'ERR_UNIT';
export const ERR_REQUEST = 'ERR_REQUEST';

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
    this.code = ERR_USAGE;
  }
}

export class PolicyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'PolicyError';
    this.code = ERR_POLICY;
  }
}

export class UnitError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UnitError';
    this.code = ERR_UNIT;
  }
}

export class RequestError extends Error {
  constructor(message) {
    super(message);
    this.name = 'RequestError';
    this.code = ERR_REQUEST;
  }
}
