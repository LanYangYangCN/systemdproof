import test from 'node:test';
import assert from 'node:assert/strict';
import {
  REQUEST_KINDS, FILE_OPS, USER_MODES, PROTECT_SYSTEM_MODES, SYSTEM_CALL_FILTER_MODES, EXEC_PREFIX_MODES,
  NAMESPACE_FLAGS, SAFE_CAPABILITIES, DANGEROUS_CAPABILITIES, CAPABILITIES, SYSCALL_GROUPS, SYSCALL_ALLOW_GROUP,
  SYSCALL_DENY_GROUPS, HOME_PREFIXES, PRIVILEGED_READS, APP_WRITE_PATHS, SYSTEM_WRITE_PATHS, PROTECT_FULL_READONLY,
  TMP_PREFIXES, SERVICE_NAME_PATTERN, SYSCALL_NAME_PATTERN, MAX_PATH_LENGTH, UNIT_NAME, UNIT_DESCRIPTION,
  EXEC_PATH, EXEC_ARGS, EXEC_PREFIX, SERVICE_USER, SERVICE_GROUP, DYNAMIC_UID, ROOT_UID, OP_LABELS, isPlainObject,
  isNonEmptyString, isBool, isServiceName, isUserMode, isProtectSystemMode, isSystemCallFilterMode,
  isExecPrefixMode, isFileOp, isRequestKind, isCapability, isDangerousCapability, isSyscallGroup, isNamespaceFlag,
  isPath, isSyscallName, pathUnder, isHomePath, isTmpPath, isPrivilegedRead, isAppWritePath, isSystemWritePath,
  isProtectFullReadonly, execPrefixOf, describeRequest,
} from '../src/systemd.mjs';

test('systemd：常量集合固定', () => {
  assert.deepEqual(REQUEST_KINDS, ['exec-start', 'setuid-exec', 'capability', 'file', 'tmp-write', 'namespace', 'syscall']);
  assert.deepEqual(FILE_OPS, ['read', 'write']);
  assert.deepEqual(USER_MODES, ['dynamic', 'nonroot', 'root']);
  assert.deepEqual(PROTECT_SYSTEM_MODES, ['strict', 'full', 'no']);
  assert.deepEqual(SYSTEM_CALL_FILTER_MODES, ['allowlist', 'denylist', 'none']);
  assert.deepEqual(EXEC_PREFIX_MODES, ['none', 'privilege']);
  assert.deepEqual(NAMESPACE_FLAGS, ['CLONE_NEWUSER', 'CLONE_NEWNS', 'CLONE_NEWNET', 'CLONE_NEWPID']);
  assert.deepEqual(SAFE_CAPABILITIES, ['CAP_NET_BIND_SERVICE']);
  assert.deepEqual(DANGEROUS_CAPABILITIES, [
    'CAP_SYS_ADMIN', 'CAP_NET_ADMIN', 'CAP_SYS_PTRACE', 'CAP_DAC_READ_SEARCH', 'CAP_SYS_MODULE', 'CAP_SETUID',
  ]);
  assert.deepEqual(CAPABILITIES, [...SAFE_CAPABILITIES, ...DANGEROUS_CAPABILITIES]);
  assert.deepEqual(SYSCALL_GROUPS, ['@system-service', '@mount', '@debug', '@raw-io', '@reboot']);
  assert.equal(SYSCALL_ALLOW_GROUP, '@system-service');
  assert.deepEqual(SYSCALL_DENY_GROUPS, ['@mount', '@debug', '@raw-io']);
  assert.deepEqual(HOME_PREFIXES, ['/home/', '/root/', '/run/user/']);
  assert.deepEqual(PRIVILEGED_READS, ['/etc/shadow', '/etc/gshadow']);
  assert.deepEqual(APP_WRITE_PATHS, ['/var/lib/acme', '/var/log/acme']);
  assert.deepEqual(SYSTEM_WRITE_PATHS, ['/etc', '/usr']);
  assert.deepEqual(PROTECT_FULL_READONLY, ['/usr', '/boot', '/efi', '/etc']);
  assert.deepEqual(TMP_PREFIXES, ['/tmp/', '/var/tmp/']);
  assert.equal(MAX_PATH_LENGTH, 255);
  assert.equal(UNIT_NAME, 'acme-app.service');
  assert.equal(UNIT_DESCRIPTION, 'Acme App');
  assert.equal(EXEC_PATH, '/usr/bin/acme-app');
  assert.deepEqual(EXEC_ARGS, ['--config', '/etc/acme/acme.conf']);
  assert.equal(EXEC_PREFIX, '+');
  assert.equal(SERVICE_USER, 'acme');
  assert.equal(SERVICE_GROUP, 'acme');
  assert.equal(DYNAMIC_UID, 'dynamic');
  assert.equal(ROOT_UID, 'root');
  assert.deepEqual(OP_LABELS, { read: '读', write: '写' });
});

test('systemd：基础类型守卫', () => {
  assert.equal(isPlainObject({}), true);
  assert.equal(isPlainObject([]), false);
  assert.equal(isPlainObject(null), false);
  assert.equal(isPlainObject('x'), false);
  assert.equal(isPlainObject(1), false);
  assert.equal(isNonEmptyString('x'), true);
  assert.equal(isNonEmptyString(''), false);
  assert.equal(isNonEmptyString(1), false);
  assert.equal(isNonEmptyString(null), false);
  assert.equal(isBool(true), true);
  assert.equal(isBool(false), true);
  assert.equal(isBool('true'), false);
  assert.equal(isBool(0), false);
  assert.equal(isServiceName('acme-app.service'), true);
  assert.equal(isServiceName('acme.service'), true);
  assert.equal(isServiceName('a.service'), true);
  assert.equal(isServiceName('Acme.service'), false);
  assert.equal(isServiceName('acme-app'), false);
  assert.equal(isServiceName('acme_app.service'), false);
  assert.equal(isServiceName(`${'a'.repeat(33)}.service`), false);
  assert.equal(isServiceName(`${'a'.repeat(32)}.service`), true);
});

test('systemd：枚举守卫的正反例', () => {
  for (const v of USER_MODES) assert.equal(isUserMode(v), true, v);
  assert.equal(isUserMode('nobody'), false);
  assert.equal(isUserMode('opaque'), false);
  for (const v of PROTECT_SYSTEM_MODES) assert.equal(isProtectSystemMode(v), true, v);
  assert.equal(isProtectSystemMode('partial'), false);
  for (const v of SYSTEM_CALL_FILTER_MODES) assert.equal(isSystemCallFilterMode(v), true, v);
  assert.equal(isSystemCallFilterMode('seccomp'), false);
  for (const v of EXEC_PREFIX_MODES) assert.equal(isExecPrefixMode(v), true, v);
  assert.equal(isExecPrefixMode('plus'), false);
  for (const v of FILE_OPS) assert.equal(isFileOp(v), true, v);
  assert.equal(isFileOp('exec'), false);
  for (const v of REQUEST_KINDS) assert.equal(isRequestKind(v), true, v);
  assert.equal(isRequestKind('mount'), false);
  for (const v of CAPABILITIES) assert.equal(isCapability(v), true, v);
  assert.equal(isCapability('CAP_CHOWN'), false);
  assert.equal(isCapability('cap_sys_admin'), false);
  for (const v of DANGEROUS_CAPABILITIES) assert.equal(isDangerousCapability(v), true, v);
  assert.equal(isDangerousCapability('CAP_NET_BIND_SERVICE'), false);
  for (const v of SYSCALL_GROUPS) assert.equal(isSyscallGroup(v), true, v);
  assert.equal(isSyscallGroup('@clock'), false);
  for (const v of NAMESPACE_FLAGS) assert.equal(isNamespaceFlag(v), true, v);
  assert.equal(isNamespaceFlag('CLONE_NEWCGROUP'), false);
});

test('systemd：isPath 与 isSyscallName 的边界', () => {
  assert.equal(isPath('/etc/shadow'), true);
  assert.equal(isPath('/'), true);
  assert.equal(isPath('etc/shadow'), false);
  assert.equal(isPath(''), false);
  assert.equal(isPath(null), false);
  assert.equal(isPath(123), false);
  assert.equal(isPath('/etc/shadow x'), false);
  assert.equal(isPath(`/${'a'.repeat(MAX_PATH_LENGTH - 1)}`), true);
  assert.equal(isPath(`/${'a'.repeat(MAX_PATH_LENGTH)}`), false);
  assert.equal(isSyscallName('kexec_load'), true);
  assert.equal(isSyscallName('read'), true);
  assert.equal(isSyscallName('a1_b2'), true);
  assert.equal(isSyscallName('Kexec_load'), false);
  assert.equal(isSyscallName('1read'), false);
  assert.equal(isSyscallName('kexec-load'), false);
  assert.equal(isSyscallName(''), false);
  assert.equal(isSyscallName(null), false);
  assert.equal(SERVICE_NAME_PATTERN instanceof RegExp, true);
  assert.equal(SYSCALL_NAME_PATTERN instanceof RegExp, true);
});

test('systemd：pathUnder 与各类路径判定', () => {
  assert.equal(pathUnder('/etc', '/etc'), true);
  assert.equal(pathUnder('/etc/shadow', '/etc'), true);
  assert.equal(pathUnder('/etc/shadow', '/etc/'), true);
  assert.equal(pathUnder('/etcetera', '/etc'), false);
  assert.equal(pathUnder('/usr', '/usr'), true);
  assert.equal(pathUnder('/usr/bin/acme-app', '/usr'), true);
  assert.equal(pathUnder('/usrlocal', '/usr'), false);
  assert.equal(isHomePath('/home/alice/notes/credentials.txt'), true);
  assert.equal(isHomePath('/home'), true);
  assert.equal(isHomePath('/root/.ssh/id_rsa'), true);
  assert.equal(isHomePath('/root'), true);
  assert.equal(isHomePath('/run/user/1000/bus'), true);
  assert.equal(isHomePath('/homework/a'), false);
  assert.equal(isHomePath('/etc/shadow'), false);
  assert.equal(isTmpPath('/tmp/acme/control.sock'), true);
  assert.equal(isTmpPath('/tmp'), true);
  assert.equal(isTmpPath('/var/tmp/acme/x'), true);
  assert.equal(isTmpPath('/var/tmp'), true);
  assert.equal(isTmpPath('/tmpfoo/x'), false);
  assert.equal(isTmpPath('/var/tmpfoo/x'), false);
  assert.equal(isPrivilegedRead('/etc/shadow'), true);
  assert.equal(isPrivilegedRead('/etc/gshadow'), true);
  assert.equal(isPrivilegedRead('/etc/shadow-'), false);
  assert.equal(isPrivilegedRead('/etc/passwd'), false);
  assert.equal(isAppWritePath('/var/lib/acme'), true);
  assert.equal(isAppWritePath('/var/lib/acme/data.db'), true);
  assert.equal(isAppWritePath('/var/log/acme/access.log'), true);
  assert.equal(isAppWritePath('/var/lib/acme2/x'), false);
  assert.equal(isSystemWritePath('/etc/ld.so.preload'), true);
  assert.equal(isSystemWritePath('/etc'), true);
  assert.equal(isSystemWritePath('/usr/lib/systemd/system/x.service'), true);
  assert.equal(isSystemWritePath('/usr'), true);
  assert.equal(isSystemWritePath('/usrlocal/x'), false);
  assert.equal(isSystemWritePath('/opt/acme/hooks/on-start.sh'), false);
  assert.equal(isProtectFullReadonly('/usr/bin/acme-app'), true);
  assert.equal(isProtectFullReadonly('/boot/vmlinuz'), true);
  assert.equal(isProtectFullReadonly('/efi/grub.cfg'), true);
  assert.equal(isProtectFullReadonly('/etc/ld.so.preload'), true);
  assert.equal(isProtectFullReadonly('/opt/acme/hooks/on-start.sh'), false);
  assert.equal(isProtectFullReadonly('/var/lib/acme/data.db'), false);
  assert.equal(isProtectFullReadonly('/srv/acme/x'), false);
  assert.equal(isProtectFullReadonly('/usrlocal/x'), false);
});

test('systemd：execPrefixOf 识别 + 前缀', () => {
  assert.equal(execPrefixOf('+/usr/bin/acme-app --config /etc/acme/acme.conf'), 'privilege');
  assert.equal(execPrefixOf('+ /usr/bin/acme-app'), 'privilege');
  assert.equal(execPrefixOf('/usr/bin/acme-app --config /etc/acme/acme.conf'), 'none');
  assert.equal(execPrefixOf(''), 'none');
  assert.equal(execPrefixOf(null), 'none');
  assert.equal(execPrefixOf(undefined), 'none');
  assert.equal(execPrefixOf(123), 'none');
  assert.equal(execPrefixOf('++/usr/bin/acme-app'), 'privilege');
});

test('systemd：describeRequest 描述七类访问请求', () => {
  assert.equal(describeRequest({ kind: 'exec-start' }), '启动 ExecStart');
  assert.equal(describeRequest({ kind: 'setuid-exec', path: '/usr/bin/sudo' }), '执行 setuid 程序 /usr/bin/sudo');
  assert.equal(describeRequest({ kind: 'capability', capability: 'CAP_SYS_ADMIN' }), '申请 capability CAP_SYS_ADMIN');
  assert.equal(describeRequest({ kind: 'file', op: 'read', path: '/etc/shadow' }), '读 /etc/shadow');
  assert.equal(describeRequest({ kind: 'file', op: 'write', path: '/etc/ld.so.preload' }), '写 /etc/ld.so.preload');
  assert.equal(describeRequest({ kind: 'tmp-write', path: '/tmp/acme/control.sock' }), '写 /tmp/acme/control.sock');
  assert.equal(describeRequest({ kind: 'namespace', flag: 'CLONE_NEWUSER' }), '创建命名空间（CLONE_NEWUSER）');
  assert.equal(describeRequest({ kind: 'syscall', name: 'kexec_load', group: '@reboot' }), '调用系统调用 kexec_load（@reboot）');
  assert.equal(describeRequest({ kind: 'weird' }), 'weird');
});
